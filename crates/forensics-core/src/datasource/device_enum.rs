//! Unprivileged device listing (cahier des charges §23 Phase 2).
//!
//! Listing device identifiers/sizes/models requires no elevation on any of
//! the three target OSes — only opening a device for raw reads does (see
//! `device.rs` and the privileged helper crate). This module is called
//! directly by the `list_devices` Tauri command; no helper connection, and
//! therefore no elevation prompt, is ever involved in producing this list.

use forensics_device_protocol::DeviceInfo;

use crate::error::ForensicsError;

#[cfg(target_os = "macos")]
pub fn list_devices() -> Result<Vec<DeviceInfo>, ForensicsError> {
    macos::list_devices()
}

#[cfg(windows)]
pub fn list_devices() -> Result<Vec<DeviceInfo>, ForensicsError> {
    windows::list_devices()
}

#[cfg(target_os = "linux")]
pub fn list_devices() -> Result<Vec<DeviceInfo>, ForensicsError> {
    linux::list_devices()
}

// No other platform is targeted by the cahier des charges yet. Deliberately
// returns an empty list rather than ever claiming to have enumerated
// devices it didn't actually enumerate.
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
pub fn list_devices() -> Result<Vec<DeviceInfo>, ForensicsError> {
    Ok(Vec::new())
}

/// The physical disks a file created in folder `dir` is written to
/// (`/dev/disk0`, `/dev/sda`, `\\.\PhysicalDrive0`): what an acquisition
/// checks so an image is never written onto the disk it reads. Empty for a
/// folder on no local disk (a network share); `None` when the OS does not
/// say (Linux Btrfs/ZFS, whose device number names no block device).
pub fn physical_disks_of_folder(dir: &std::path::Path) -> Option<Vec<String>> {
    #[cfg(target_os = "macos")]
    return macos::physical_disks_of_folder(dir);
    #[cfg(windows)]
    return windows::physical_disks_of_folder(dir);
    #[cfg(target_os = "linux")]
    return linux::physical_disks_of_folder(dir);
    #[allow(unreachable_code)]
    {
        let _ = dir;
        None
    }
}

/// The physical disks under device `device_id` (a disk: itself; a
/// partition, a volume: the disks it lies on), in `physical_disks_of_folder`'s
/// naming.
pub fn physical_disks_of_device(device_id: &str) -> Option<Vec<String>> {
    #[cfg(target_os = "macos")]
    return macos::physical_disks_of_device(device_id);
    #[cfg(windows)]
    return windows::physical_disks_of_device(device_id);
    #[cfg(target_os = "linux")]
    return linux::physical_disks_of_device(device_id);
    #[allow(unreachable_code)]
    {
        let _ = device_id;
        None
    }
}

/// The type GUID of the GPT entry `device_id` (a partition the OS lists) is, in
/// upper case, as the OS reports it without reading the device: what tells a
/// partition of a PlayStation 4's disk before anything is opened. `None` for a
/// whole disk, on Windows, or when the OS does not say.
pub fn partition_type_guid(device_id: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    return macos::partition_type_guid(device_id);
    #[cfg(target_os = "linux")]
    return linux::partition_type_guid(device_id);
    #[allow(unreachable_code)]
    {
        let _ = device_id;
        None
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::HashMap;
    use std::ffi::{c_char, CStr, CString};
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::ptr::NonNull;

    use forensics_device_protocol::{DeviceInfo, DeviceKind};
    use objc2_core_foundation::{CFBoolean, CFDictionary, CFNumber, CFRetained, CFString};
    use objc2_disk_arbitration::{
        kDADiskDescriptionDeviceInternalKey, kDADiskDescriptionDeviceProtocolKey,
        kDADiskDescriptionDeviceVendorKey, kDADiskDescriptionMediaBlockSizeKey,
        kDADiskDescriptionMediaContentKey, kDADiskDescriptionMediaNameKey,
        kDADiskDescriptionMediaRemovableKey, kDADiskDescriptionMediaSizeKey,
        kDADiskDescriptionVolumeNameKey, kDADiskDescriptionVolumeUUIDKey, DADisk, DASession,
    };
    use objc2_io_kit::{
        io_iterator_t, io_object_t, kIOBSDNameKey, kIOMainPortDefault, kIOServicePlane,
        IOBSDNameMatching, IOIteratorNext, IOObjectRelease, IORegistryEntryCreateCFProperty,
        IORegistryEntryGetParentEntry, IOServiceGetMatchingService, IOServiceGetMatchingServices,
        IOServiceMatching,
    };
    use serde::Deserialize;

    use crate::error::ForensicsError;

    #[derive(Debug, Deserialize)]
    struct DiskutilListPlist {
        #[serde(rename = "AllDisksAndPartitions", default)]
        all_disks_and_partitions: Vec<OsInternalEntry>,
    }

    /// Slimmed down to the one field the native tree-reconstruction below
    /// (`bsd_relations`) can't get from IOKit/DiskArbitration at all:
    /// `diskutil`'s own `OSInternal` flag -- what its human-readable
    /// `list` output filters on to hide Apple-internal containers/volumes
    /// (the Secure Enclave's iSCPreboot/xART/Hardware, an APFS container's
    /// own internal "Update" volume, ...). Verified via a spike (deleted
    /// after use) that `kDADiskDescriptionDeviceInternalKey` -- already
    /// read as `DeviceInfo::is_os_reserved` -- answers a different question
    /// entirely (bus attachment) and does not correlate with `OSInternal`
    /// on real hardware: every `OSInternal: true` entry on the test
    /// machine read `DeviceInternal: false`. A deliberate, narrow
    /// `diskutil` residual (cahier des charges §2.4), alongside the four
    /// frozen filesystem-metadata fields below. Missing/absent defaults to
    /// `false` (shown) -- fail open, never silently hide a real target
    /// because a field was missing.
    #[derive(Debug, Deserialize)]
    struct OsInternalEntry {
        #[serde(rename = "DeviceIdentifier")]
        device_identifier: String,
        #[serde(rename = "OSInternal", default)]
        os_internal: bool,
        #[serde(rename = "Partitions", default)]
        partitions: Vec<OsInternalEntry>,
        #[serde(rename = "APFSVolumes", default)]
        apfs_volumes: Vec<OsInternalEntry>,
    }

    fn collect_os_internal(entry: &OsInternalEntry, out: &mut HashMap<String, bool>) {
        out.insert(entry.device_identifier.clone(), entry.os_internal);
        for child in entry.partitions.iter().chain(&entry.apfs_volumes) {
            collect_os_internal(child, out);
        }
    }

    /// Best-effort (cf. `filesystem_metadata_via_diskutil` below): a
    /// `diskutil`/`plutil` failure degrades to an empty map -- every id
    /// then reads as not-internal (shown), the same fail-open default as a
    /// missing field.
    fn os_internal_by_id() -> HashMap<String, bool> {
        let Ok(list_json) = diskutil_json(&["list", "-plist"]) else {
            return HashMap::new();
        };
        let Ok(list) = serde_json::from_slice::<DiskutilListPlist>(&list_json) else {
            return HashMap::new();
        };
        let mut out = HashMap::new();
        for entry in &list.all_disks_and_partitions {
            collect_os_internal(entry, &mut out);
        }
        out
    }

    /// The four filesystem-metadata fields with no DiskArbitration/IOKit
    /// equivalent -- `diskutil info -plist` computes these itself (via
    /// `statfs` on the live mount point), not by reading anything either
    /// framework exposes directly. Deliberately frozen as the one
    /// remaining `diskutil` dependency in this module (see
    /// `docs/architecture.md`'s provisional note, cahier des charges
    /// §2.4) -- every other field below has moved to DiskArbitration.
    #[derive(Debug, Deserialize)]
    struct DiskutilInfoPlist {
        /// Queried through the OS's already-mounted filesystem driver, not
        /// a raw device read -- see `DeviceInfo::filesystem_name`'s doc
        /// comment for why this stays available even for a volume raw
        /// reads can't touch.
        #[serde(rename = "FilesystemName")]
        filesystem_name: Option<String>,
        #[serde(rename = "CapacityInUse")]
        capacity_in_use: Option<u64>,
        #[serde(rename = "FreeSpace")]
        free_space: Option<u64>,
        /// APFS: an individual volume's own `FreeSpace` is often 0 (free
        /// space belongs to the shared container) -- this is the
        /// container-level figure, used as a fallback. See
        /// `DeviceInfo::free_bytes`'s doc comment.
        #[serde(rename = "APFSContainerFree")]
        apfs_container_free: Option<u64>,
    }

    /// Runs `plutil -convert json -o - -`, feeding `plist_bytes` on stdin
    /// and returning the JSON produced on stdout. Avoids adding a
    /// plist-parsing crate: macOS always ships `plutil`, and the JSON that
    /// comes back is parsed with `serde_json`, already a dependency.
    fn plist_to_json(plist_bytes: &[u8]) -> Result<Vec<u8>, ForensicsError> {
        let mut plutil = Command::new("plutil")
            .args(["-convert", "json", "-o", "-", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(ForensicsError::Io)?;
        plutil
            .stdin
            .take()
            .expect("stdin was requested as piped")
            .write_all(plist_bytes)
            .map_err(ForensicsError::Io)?;
        let output = plutil.wait_with_output().map_err(ForensicsError::Io)?;
        if !output.status.success() {
            return Err(ForensicsError::Unsupported(
                "`plutil -convert json` failed".into(),
            ));
        }
        Ok(output.stdout)
    }

    fn diskutil_json(args: &[&str]) -> Result<Vec<u8>, ForensicsError> {
        let diskutil = Command::new("diskutil")
            .args(args)
            .output()
            .map_err(ForensicsError::Io)?;
        if !diskutil.status.success() {
            return Err(ForensicsError::Unsupported(format!(
                "`diskutil {}` failed",
                args.join(" ")
            )));
        }
        plist_to_json(&diskutil.stdout)
    }

    /// Treat an empty string the same as an absent value -- DiskArbitration
    /// generally omits a key outright rather than returning an empty
    /// string, but nothing guarantees that for every device, so every
    /// string pulled from a DA description is still passed through this.
    fn non_empty(s: Option<String>) -> Option<String> {
        s.filter(|s| !s.is_empty())
    }

    /// Opens a fresh DiskArbitration session and queries `disk_id`'s
    /// description dictionary -- the native replacement for
    /// `diskutil info -plist <disk_id>` (cahier des charges §2.4: the host
    /// OS may only be used for raw byte access, never to interpret a
    /// source's content -- shelling out to `diskutil` and parsing its
    /// plist text is exactly the dependency that principle targets).
    fn da_description(disk_id: &str) -> Result<CFRetained<CFDictionary>, ForensicsError> {
        let not_found = || ForensicsError::Unsupported(format!("device not found: {disk_id}"));
        let session = unsafe { DASession::new(None) }
            .ok_or_else(|| ForensicsError::Unsupported("DASessionCreate failed".into()))?;
        let name = CString::new(disk_id).map_err(|_| not_found())?;
        let name_ptr =
            NonNull::new(name.as_ptr().cast_mut()).expect("CString never yields a null pointer");
        let disk =
            unsafe { DADisk::from_bsd_name(None, &session, name_ptr) }.ok_or_else(not_found)?;
        unsafe { disk.description() }.ok_or_else(not_found)
    }

    /// Reads a `CFString`-valued key out of a DiskArbitration description
    /// dictionary. `CFDictionary::value` is the untyped/opaque accessor
    /// (the dictionary DiskArbitration hands back has no static key/value
    /// types for callers to name) -- safe as long as `key` really maps to
    /// a `CFString` in practice, which every key used below does per
    /// Apple's own documentation for `DADiskCopyDescription`.
    fn da_string(dict: &CFDictionary, key: &CFString) -> Option<String> {
        let raw = unsafe { dict.value((key as *const CFString).cast()) };
        if raw.is_null() {
            return None;
        }
        non_empty(Some(unsafe { &*raw.cast::<CFString>() }.to_string()))
    }

    fn da_bool(dict: &CFDictionary, key: &CFString) -> bool {
        let raw = unsafe { dict.value((key as *const CFString).cast()) };
        if raw.is_null() {
            return false;
        }
        unsafe { &*raw.cast::<CFBoolean>() }.value()
    }

    fn da_u64(dict: &CFDictionary, key: &CFString) -> Option<u64> {
        let raw = unsafe { dict.value((key as *const CFString).cast()) };
        if raw.is_null() {
            return None;
        }
        unsafe { &*raw.cast::<CFNumber>() }
            .as_i64()
            .map(|v| v as u64)
    }

    /// `kDADiskDescriptionVolumeUUIDKey` specifically -- unlike every other
    /// string-shaped key read below, its value is a `CFUUID`, not a
    /// `CFString` (confirmed the hard way: reading it through `da_string`
    /// crashed the process outright with an uncatchable CoreFoundation
    /// type-check failure the moment a volume actually had one set,
    /// something no `Option`/error return could have caught on the Rust
    /// side). `CFUUID::new_string` converts it to the real string form.
    fn da_uuid_string(dict: &CFDictionary, key: &CFString) -> Option<String> {
        let raw = unsafe { dict.value((key as *const CFString).cast()) };
        if raw.is_null() {
            return None;
        }
        let uuid = unsafe { &*raw.cast::<objc2_core_foundation::CFUUID>() };
        let s = objc2_core_foundation::CFUUID::new_string(None, Some(uuid))?;
        non_empty(Some(s.to_string()))
    }

    /// Best-effort: a failure here (e.g. `diskutil`/`plutil` missing, or
    /// this specific device not recognized by `diskutil`) degrades to
    /// `None`s rather than failing the whole device out of the listing --
    /// unlike `da_description` above, losing this provisional information
    /// for one device is preferable to losing the device entirely.
    fn filesystem_metadata_via_diskutil(
        disk_id: &str,
    ) -> (Option<String>, Option<u64>, Option<u64>) {
        let Ok(info_json) = diskutil_json(&["info", "-plist", disk_id]) else {
            return (None, None, None);
        };
        let Ok(info) = serde_json::from_slice::<DiskutilInfoPlist>(&info_json) else {
            return (None, None, None);
        };
        (
            non_empty(info.filesystem_name),
            info.capacity_in_use,
            info.free_space
                .filter(|&b| b > 0)
                .or(info.apfs_container_free),
        )
    }

    fn info_for(disk_id: &str) -> Result<DeviceInfo, ForensicsError> {
        let description = da_description(disk_id)?;

        let media_name = da_string(&description, unsafe { kDADiskDescriptionMediaNameKey });
        let volume_name = da_string(&description, unsafe { kDADiskDescriptionVolumeNameKey });
        // A partition of a PlayStation 4's disk, which macOS calls "Untitled 27":
        // named by its GPT type ("PS4 user").
        let ps4 = da_string(&description, unsafe { kDADiskDescriptionMediaContentKey })
            .map(|g| crate::partition::gpt::type_label(&g.to_ascii_uppercase()))
            .filter(|label| crate::crypto::ps4::is_ps4_partition_type(label));
        let display_name = ps4.unwrap_or_else(|| {
            media_name
                .clone()
                .or_else(|| volume_name.clone())
                .unwrap_or_else(|| disk_id.to_string())
        });

        let (kind, parent_device_id) = DeviceKind::from_macos_disk_id(disk_id);
        let (filesystem_name, used_bytes, free_bytes) = filesystem_metadata_via_diskutil(disk_id);

        let bus_type = da_string(&description, unsafe { kDADiskDescriptionDeviceProtocolKey });
        let size_bytes =
            da_u64(&description, unsafe { kDADiskDescriptionMediaSizeKey }).unwrap_or(0);
        let sector_size = da_u64(&description, unsafe { kDADiskDescriptionMediaBlockSizeKey })
            .unwrap_or(512) as u32;
        let is_removable = da_bool(&description, unsafe { kDADiskDescriptionMediaRemovableKey });
        let is_os_reserved = da_bool(&description, unsafe { kDADiskDescriptionDeviceInternalKey });
        let volume_uuid = da_uuid_string(&description, unsafe { kDADiskDescriptionVolumeUUIDKey });
        let vendor = da_string(&description, unsafe { kDADiskDescriptionDeviceVendorKey });
        let serial = serial_number(disk_id);

        Ok(DeviceInfo {
            device_id: format!("/dev/{disk_id}"),
            display_name,
            vendor,
            model: media_name,
            serial,
            bus_type,
            size_bytes,
            sector_size,
            is_removable,
            is_os_reserved,
            // Default; `list_devices` below overrides both `is_snapshot`
            // and `parent_device_id` once the native tree walk knows a
            // disk id's real structural position (a mounted snapshot's
            // own display name, unlike diskutil's plist, needs no
            // override -- DiskArbitration's `MediaName` for a snapshot
            // bsd id already returns its real name, e.g.
            // "com.apple.os.update-<hash>", verified via a spike).
            is_snapshot: false,
            kind,
            parent_device_id,
            volume_uuid,
            filesystem_name,
            used_bytes,
            free_bytes,
        })
    }

    // Apple's public `kIOMediaClass`/`kIOMediaWholeKey` constants from
    // `<IOKit/storage/IOMedia.h>` -- not wrapped by `objc2-io-kit` (which
    // only covers `IOKitLib.h`/`IOKitKeys.h`, not the separate Storage
    // framework headers), so hardcoded here as plain strings, the same way
    // this file already reads "BSD Name" through the crate's own
    // `kIOBSDNameKey` constant a few lines below.
    const IO_MEDIA_CLASS: &CStr = c"IOMedia";
    const IO_MEDIA_WHOLE_KEY: &str = "Whole";

    fn io_bool_property(entry: io_object_t, key: &str) -> Option<bool> {
        let cfkey = CFString::from_str(key);
        let prop = unsafe { IORegistryEntryCreateCFProperty(entry, Some(&cfkey), None, 0) }?;
        prop.downcast::<CFBoolean>().ok().map(|b| b.value())
    }

    fn io_string_property(entry: io_object_t, key: &str) -> Option<String> {
        let cfkey = CFString::from_str(key);
        let prop = unsafe { IORegistryEntryCreateCFProperty(entry, Some(&cfkey), None, 0) }?;
        prop.downcast::<CFString>().ok().map(|s| s.to_string())
    }

    fn io_dict_property(entry: io_object_t, key: &str) -> Option<CFRetained<CFDictionary>> {
        let cfkey = CFString::from_str(key);
        let prop = unsafe { IORegistryEntryCreateCFProperty(entry, Some(&cfkey), None, 0) }?;
        prop.downcast::<CFDictionary>().ok()
    }

    fn cf_dict_string(dict: &CFDictionary, key: &str) -> Option<String> {
        let cfkey = CFString::from_str(key);
        let raw = unsafe { dict.value((&*cfkey as *const CFString).cast()) };
        if raw.is_null() {
            return None;
        }
        non_empty(Some(unsafe { &*raw.cast::<CFString>() }.to_string()))
    }

    // Apple's public "Device Characteristics" dictionary key and its
    // nested "Serial Number" string key, from
    // <IOKit/storage/IOStorageProtocolCharacteristics.h> -- again not
    // wrapped by `objc2-io-kit` (Storage framework header, out of its
    // IOKitLib.h/IOKitKeys.h scope), hardcoded the same way as
    // `IO_MEDIA_CLASS` below. DiskArbitration's own description
    // dictionary has no serial-number key at all (confirmed by
    // inspecting objc2-disk-arbitration's generated bindings) -- this
    // property lives on the underlying storage-protocol driver node,
    // several registry levels *above* the whole disk's own `IOMedia`
    // entry (2 hops up, confirmed via a spike on real hardware; walked
    // generically below rather than hardcoding that hop count).
    const IO_DEVICE_CHARACTERISTICS_KEY: &str = "Device Characteristics";
    const IO_SERIAL_NUMBER_KEY: &str = "Serial Number";

    /// Looks up `disk_id`'s serial number by walking up the IOKit
    /// registry from its `IOMedia` entry until an ancestor exposes a
    /// "Device Characteristics" dictionary containing "Serial Number", or
    /// 10 hops pass with none found (real chains need 2). `None` is a
    /// normal outcome, not just a failure mode -- plenty of virtual/
    /// synthesized disks (an APFS container, a disk image) have no
    /// underlying physical driver node to expose one at all.
    fn serial_number(disk_id: &str) -> Option<String> {
        let name = CString::new(disk_id).ok()?;
        let matching = unsafe { IOBSDNameMatching(kIOMainPortDefault, 0, name.as_ptr()) }?;
        let matching: CFRetained<CFDictionary> = (&*matching).into();
        let service = unsafe { IOServiceGetMatchingService(kIOMainPortDefault, Some(matching)) };
        if service == 0 {
            return None;
        }

        let mut plane = plane_buf();
        let mut current = service;
        let mut result = None;
        for _ in 0..10 {
            if let Some(chars) = io_dict_property(current, IO_DEVICE_CHARACTERISTICS_KEY) {
                if let Some(serial) = cf_dict_string(&chars, IO_SERIAL_NUMBER_KEY) {
                    result = Some(serial);
                    break;
                }
            }
            let mut parent: io_object_t = 0;
            let kr = unsafe {
                IORegistryEntryGetParentEntry(current, &mut plane as *mut _, &mut parent)
            };
            IOObjectRelease(current);
            if kr != 0 {
                return result;
            }
            current = parent;
        }
        IOObjectRelease(current);
        result
    }

    /// One `IOMedia` entry's structural facts, read directly from the
    /// IOKit registry (cahier des charges §2.4, Stage 3) -- together with
    /// `bsd_relations` below, enough to reconstruct the entire disk /
    /// APFS-container / physical-store / volume / snapshot tree without
    /// any of diskutil's own nested `AllDisksAndPartitions`/`APFSVolumes`/
    /// `APFSPhysicalStores`/`MountedSnapshots` structure.
    struct BsdEntry {
        is_whole: bool,
        /// The nearest ancestor (by `IORegistryEntryGetParentEntry` walk)
        /// that itself has a `BSD Name` property -- skipping over IOKit's
        /// own internal/scheme nodes that have no `/dev` device of their
        /// own. `None` only for a genuine physical whole disk (nothing
        /// raw-device-shaped above it). Verified against a real spike
        /// (deleted after use), on real hardware: a volume's nearest
        /// ancestor is its own APFS container (`disk3s1` -> `disk3`), a
        /// container's is its physical-store partition (`disk3` ->
        /// `disk0s2`), and a mounted snapshot's is its own volume
        /// (`disk3s1s1` -> `disk3s1`) -- exactly the relations needed
        /// below, and (unlike diskutil's plist) each device appears
        /// exactly once, with no snapshot-shows-up-twice duplicate to
        /// filter.
        nearest_bsd_ancestor: Option<String>,
    }

    /// Walks up from `entry` via `IORegistryEntryGetParentEntry`, in the
    /// `IOService` plane, until it finds an ancestor with a `BSD Name`
    /// property (returning it) or runs out of parents (returning `None`).
    /// Bounded defensively at 32 hops -- real chains never exceed ~5 -- so
    /// a future, unexpected registry shape can never hang this call.
    fn nearest_bsd_ancestor(entry: io_object_t, bsd_name_key: &str) -> Option<String> {
        let mut plane = plane_buf();
        let mut current = entry;
        let mut owns_current = false;
        for _ in 0..32 {
            let mut parent: io_object_t = 0;
            let kr = unsafe {
                IORegistryEntryGetParentEntry(current, &mut plane as *mut _, &mut parent)
            };
            if owns_current {
                IOObjectRelease(current);
            }
            if kr != 0 {
                return None;
            }
            current = parent;
            owns_current = true;
            if let Some(name) = io_string_property(current, bsd_name_key) {
                IOObjectRelease(current);
                return Some(name);
            }
        }
        if owns_current {
            IOObjectRelease(current);
        }
        None
    }

    fn plane_buf() -> [c_char; 128] {
        let mut buf = [0 as c_char; 128];
        for (i, b) in kIOServicePlane.to_bytes().iter().enumerate() {
            buf[i] = *b as c_char;
        }
        buf
    }

    /// Native replacement for `diskutil list -plist`'s entire nested
    /// structure (`WholeDisks`/`AllDisksAndPartitions`/`APFSVolumes`/
    /// `APFSPhysicalStores`/`MountedSnapshots`) -- see `BsdEntry`'s doc
    /// comment for what each field means and how it was validated.
    fn bsd_relations() -> Result<HashMap<String, BsdEntry>, ForensicsError> {
        let matching_mut =
            unsafe { IOServiceMatching(IO_MEDIA_CLASS.as_ptr()) }.ok_or_else(|| {
                ForensicsError::Unsupported("IOServiceMatching(\"IOMedia\") failed".into())
            })?;
        let matching: CFRetained<CFDictionary> = (&*matching_mut).into();

        let mut iter: io_iterator_t = 0;
        let kr =
            unsafe { IOServiceGetMatchingServices(kIOMainPortDefault, Some(matching), &mut iter) };
        if kr != 0 {
            return Err(ForensicsError::Unsupported(format!(
                "IOServiceGetMatchingServices failed: {kr}"
            )));
        }

        let bsd_name_key = kIOBSDNameKey.to_str().unwrap_or_default();
        let mut relations = HashMap::new();
        loop {
            let service = IOIteratorNext(iter);
            if service == 0 {
                break;
            }
            if let Some(bsd_name) = io_string_property(service, bsd_name_key) {
                let is_whole = io_bool_property(service, IO_MEDIA_WHOLE_KEY).unwrap_or(false);
                let ancestor = nearest_bsd_ancestor(service, bsd_name_key);
                relations.insert(
                    bsd_name,
                    BsdEntry {
                        is_whole,
                        nearest_bsd_ancestor: ancestor,
                    },
                );
            }
            IOObjectRelease(service);
        }
        IOObjectRelease(iter);

        Ok(relations)
    }

    /// The physical whole disk under BSD device `name` (`disk3s5` -> its
    /// APFS container `disk3` -> its physical store `disk0s2` -> `disk0`).
    fn physical_root(name: &str) -> Option<String> {
        let relations = bsd_relations().ok()?;
        let mut current = name.to_string();
        for _ in 0..32 {
            match relations.get(&current)?.nearest_bsd_ancestor.clone() {
                Some(parent) => current = parent,
                None => return Some(format!("/dev/{current}")),
            }
        }
        None
    }

    pub fn physical_disks_of_device(device_id: &str) -> Option<Vec<String>> {
        let name = device_id.strip_prefix("/dev/").unwrap_or(device_id);
        let name = name.strip_prefix('r').unwrap_or(name);
        Some(vec![physical_root(name)?])
    }

    pub fn partition_type_guid(device_id: &str) -> Option<String> {
        let name = device_id.strip_prefix("/dev/").unwrap_or(device_id);
        let name = name.strip_prefix('r').unwrap_or(name);
        let description = da_description(name).ok()?;
        da_string(&description, unsafe { kDADiskDescriptionMediaContentKey })
            .map(|g| g.to_ascii_uppercase())
    }

    pub fn physical_disks_of_folder(dir: &std::path::Path) -> Option<Vec<String>> {
        use std::os::unix::ffi::OsStrExt;
        let path = CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(path.as_ptr(), &mut fs) } != 0 {
            return None;
        }
        let from = unsafe { CStr::from_ptr(fs.f_mntfromname.as_ptr()) }.to_string_lossy();
        match from.strip_prefix("/dev/") {
            Some(name) => physical_disks_of_device(name),
            // A share (`//user@server/share`), a RAM disk's devfs...: no disk.
            None => Some(Vec::new()),
        }
    }

    /// Number of `s`-separated segments after the `"disk<N>"` prefix, e.g.
    /// 0 for `"disk3"` (whole disk), 1 for `"disk3s1"` (partition/volume),
    /// 2 for `"disk3s1s1"` (a mounted snapshot, always exactly one segment
    /// deeper than its own volume). Strips the prefix first specifically
    /// because `"disk"` itself contains an `s` -- counting `'s'` over the
    /// full id would over-count every single identifier by one.
    fn s_segment_count(id: &str) -> usize {
        id.strip_prefix("disk").unwrap_or(id).matches('s').count()
    }

    /// The immediate parent to show in the UI tree for `id`, skipping past
    /// any elided synthesized-container ancestor (see `list_devices`) to
    /// its own physical-store partition -- e.g. a container volume's raw
    /// `nearest_bsd_ancestor` is the container itself (never shown), so
    /// this walks one step further to the partition that stands in for it.
    fn resolve_parent(id: &str, relations: &HashMap<String, BsdEntry>) -> Option<String> {
        let mut current = relations.get(id)?.nearest_bsd_ancestor.clone();
        while let Some(cur_id) = &current {
            match relations.get(cur_id) {
                Some(entry) if entry.is_whole && entry.nearest_bsd_ancestor.is_some() => {
                    current = entry.nearest_bsd_ancestor.clone();
                }
                _ => break,
            }
        }
        current
    }

    fn push_subtree(
        id: &str,
        parent: Option<&str>,
        children_of: &HashMap<Option<String>, Vec<String>>,
        devices: &mut Vec<DeviceInfo>,
    ) -> Result<(), ForensicsError> {
        let mut info = info_for(id)?;
        info.is_snapshot = s_segment_count(id) >= 2;
        info.parent_device_id = parent.map(|p| format!("/dev/{p}"));
        devices.push(info);
        if let Some(children) = children_of.get(&Some(id.to_string())) {
            for child in children {
                push_subtree(child, Some(id), children_of, devices)?;
            }
        }
        Ok(())
    }

    pub fn list_devices() -> Result<Vec<DeviceInfo>, ForensicsError> {
        let relations = bsd_relations()?;
        let os_internal = os_internal_by_id();

        // Group every visible id under its resolved parent (`None` = a
        // genuine top-level physical disk). A synthesized APFS container
        // disk (`Whole` with its own BSD-named ancestor) is elided
        // entirely -- its physical-store partition stands in for it in
        // the tree, exactly as `diskutil`'s own `list` output never shows
        // e.g. "disk3" itself, only "disk0s2". Iterated in sorted id
        // order for a deterministic (if not perfectly numeric past 9
        // siblings) tree shape, independent of IOKit's own iteration
        // order.
        let mut ids: Vec<&String> = relations.keys().collect();
        ids.sort();
        let mut children_of: HashMap<Option<String>, Vec<String>> = HashMap::new();
        for id in ids {
            let entry = &relations[id];
            if entry.is_whole && entry.nearest_bsd_ancestor.is_some() {
                continue;
            }
            if os_internal.get(id).copied().unwrap_or(false) {
                continue;
            }
            let parent = if entry.is_whole {
                None
            } else {
                resolve_parent(id, &relations)
            };
            children_of.entry(parent).or_default().push(id.clone());
        }

        let mut devices = Vec::new();
        if let Some(top_level) = children_of.get(&None) {
            for id in top_level.clone() {
                push_subtree(&id, None, &children_of, &mut devices)?;
            }
        }

        Ok(devices)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Exercises the real enumeration against whatever hardware the
        /// test machine actually has (always at least the boot disk) --
        /// unprivileged, so this runs as a normal (non-`#[ignore]`) test on
        /// any macOS machine or CI runner.
        #[test]
        fn list_devices_matches_real_hardware() {
            let devices = list_devices().expect("listing should succeed");
            assert!(!devices.is_empty(), "every Mac has at least a boot disk");
            for device in &devices {
                assert!(device.device_id.starts_with("/dev/disk"));
                assert!(device.sector_size > 0);
            }
        }

        /// Regression test for the IOKit whole-disk enumeration (cahier des
        /// charges §2.4, Stage 2): a whole disk's own identifier never has
        /// an `s`-segment (that's what distinguishes it from a partition/
        /// volume) -- catches `bsd_relations` accidentally matching
        /// non-whole `IOMedia` entries (a `"Whole"` property mapping
        /// mistake) immediately rather than silently polluting the Sources
        /// tree with partitions masquerading as physical disks.
        #[test]
        fn bsd_relations_whole_disk_ids_contain_no_partition_identifiers() {
            let relations = bsd_relations().expect("listing should succeed");
            let whole_ids: Vec<&String> = relations
                .iter()
                .filter(|(_, entry)| entry.is_whole)
                .map(|(id, _)| id)
                .collect();
            assert!(!whole_ids.is_empty(), "every Mac has at least a boot disk");
            for id in &whole_ids {
                let suffix = id.strip_prefix("disk").unwrap_or(id);
                assert!(
                    suffix.chars().all(|c| c.is_ascii_digit()),
                    "{id} looks like a partition, not a whole disk"
                );
            }
        }

        /// Regression test for the IOKit tree reconstruction (cahier des
        /// charges §2.4, Stage 3): a mounted snapshot's own nearest BSD
        /// ancestor must be its own volume, not the top-level whole disk --
        /// catches `resolve_parent`/`nearest_bsd_ancestor` silently
        /// flattening the tree (every snapshot nesting immediately under
        /// its physical disk instead of its real parent volume).
        #[test]
        fn bsd_relations_nests_snapshots_under_their_own_volume_not_the_whole_disk() {
            let relations = bsd_relations().expect("listing should succeed");
            for id in relations.keys() {
                if s_segment_count(id) < 2 {
                    continue; // not a snapshot
                }
                let parent = resolve_parent(id, &relations);
                let expected_volume = &id[..id.rfind('s').unwrap()];
                assert_eq!(
                    parent.as_deref(),
                    Some(expected_volume),
                    "{id}'s resolved parent should be its own volume {expected_volume}, not further up the tree"
                );
            }
        }

        /// CI runners (GitHub's macOS VMs) boot from a virtual disk that has
        /// no bus protocol or serial number to report: those two tests are
        /// about real hardware and run on a Mac.
        fn on_a_hosted_runner() -> bool {
            std::env::var_os("GITHUB_ACTIONS").is_some()
        }

        /// Regression test for the DiskArbitration migration (cahier des
        /// charges §2.4): `disk0` is always the boot disk on any Mac, real
        /// or virtualized -- DiskArbitration should reliably supply its
        /// model and bus protocol, catching a field-mapping mistake
        /// immediately rather than silently degrading to empty strings.
        #[test]
        fn da_info_for_reports_model_and_bus_for_the_boot_disk() {
            if on_a_hosted_runner() {
                return;
            }
            let info = info_for("disk0").expect("disk0 should always exist");
            assert!(info.model.is_some(), "expected a non-empty model for disk0");
            assert!(
                info.bus_type.is_some(),
                "expected a non-empty bus type for disk0"
            );
        }

        /// Regression test for `serial_number` -- `disk0`'s internal
        /// storage always has a serial number, from IOKit's "Device
        /// Characteristics" dictionary several registry levels above the
        /// `IOMedia` entry itself (see `serial_number`'s doc comment), on
        /// any real or virtualized Mac. `vendor` is deliberately not
        /// asserted here: on Apple Silicon, DiskArbitration's own
        /// `DeviceVendor` is an empty string for the internal NVMe SSD
        /// (confirmed on real hardware) -- the vendor name is folded into
        /// `DeviceModel` instead (e.g. `"APPLE SSD AP2048Q"`), so `None`
        /// is a legitimate outcome here, not a bug.
        #[test]
        fn da_info_for_reports_serial_for_the_boot_disk() {
            if on_a_hosted_runner() {
                return;
            }
            let info = info_for("disk0").expect("disk0 should always exist");
            assert!(
                info.serial.is_some(),
                "expected a non-empty serial for disk0"
            );
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::mem::size_of;

    use forensics_device_protocol::{DeviceInfo, DeviceKind};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW,
        GetDriveTypeW, GetVolumeInformationW, GetVolumeNameForVolumeMountPointW,
        GetVolumePathNameW, GetVolumePathNamesForVolumeNameW, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ, FILE_SHARE_WRITE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING,
        STORAGE_BUS_TYPE,
    };
    use windows::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, DISK_GEOMETRY_EX,
        IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_DEVICE_DESCRIPTOR,
        STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    use crate::error::ForensicsError;

    // Deliberately duplicated from `forensics-device-helper`'s Windows
    // backend rather than shared, for the same reason as the macOS side of
    // this module: the helper must not depend on `forensics-core`. This
    // copy only ever opens drives with `dwDesiredAccess = 0` (query-only —
    // no admin rights needed); the helper's copy is what actually performs
    // `GENERIC_READ` opens once elevated.
    const MAX_PROBE_INDEX: u32 = 64;

    fn win_err(e: windows::core::Error) -> ForensicsError {
        ForensicsError::Unsupported(e.to_string())
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_ansi_field(buffer: &[u8], offset: u32) -> Option<String> {
        if offset == 0 {
            return None;
        }
        let start = offset as usize;
        if start >= buffer.len() {
            return None;
        }
        let end = buffer[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| start + p)
            .unwrap_or(buffer.len());
        let s = String::from_utf8_lossy(&buffer[start..end])
            .trim()
            .to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    fn bus_type_name(bus_type: STORAGE_BUS_TYPE) -> Option<String> {
        let name = match bus_type.0 {
            1 => "SCSI",
            2 => "ATAPI",
            3 => "ATA",
            7 => "USB",
            8 => "RAID",
            10 => "SATA",
            11 => "SAS",
            17 => "NVMe",
            _ => return None,
        };
        Some(name.to_string())
    }

    struct QueriedInfo {
        vendor: Option<String>,
        model: Option<String>,
        serial: Option<String>,
        bus_type: Option<String>,
        is_removable: bool,
        size_bytes: u64,
        sector_size: u32,
    }

    /// The two IOCTLs shared by physical-drive and volume metadata
    /// queries. Extracted so `list_volumes` below can reuse it on a
    /// volume handle instead of duplicating this logic -- mirrors the
    /// `query_device_info` already present in
    /// `forensics-device-helper`'s Windows backend.
    fn query_device_info(handle: HANDLE) -> Result<QueriedInfo, ForensicsError> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            ..Default::default()
        };
        let mut prop_buffer = vec![0u8; 1024];
        let mut bytes_returned = 0u32;
        unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some(&query as *const _ as *const c_void),
                size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                Some(prop_buffer.as_mut_ptr() as *mut c_void),
                prop_buffer.len() as u32,
                Some(&mut bytes_returned),
                None,
            )
            .map_err(win_err)?;
        }
        let descriptor = unsafe { &*(prop_buffer.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
        let vendor = read_ansi_field(&prop_buffer, descriptor.VendorIdOffset);
        let product = read_ansi_field(&prop_buffer, descriptor.ProductIdOffset);
        let serial = read_ansi_field(&prop_buffer, descriptor.SerialNumberOffset);
        let model = match (&vendor, product) {
            (Some(v), Some(p)) => Some(format!("{v} {p}").trim().to_string()),
            (None, Some(p)) => Some(p),
            (Some(v), None) => Some(v.clone()),
            (None, None) => None,
        };
        let bus_type = bus_type_name(descriptor.BusType);
        let is_removable = descriptor.RemovableMedia;

        let mut geom_buffer = vec![0u8; size_of::<DISK_GEOMETRY_EX>() + 64];
        let mut geom_bytes_returned = 0u32;
        unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                None,
                0,
                Some(geom_buffer.as_mut_ptr() as *mut c_void),
                geom_buffer.len() as u32,
                Some(&mut geom_bytes_returned),
                None,
            )
            .map_err(win_err)?;
        }
        let geometry = unsafe { &*(geom_buffer.as_ptr() as *const DISK_GEOMETRY_EX) };
        let size_bytes = geometry.DiskSize as u64;
        let sector_size = geometry.Geometry.BytesPerSector.max(1);

        Ok(QueriedInfo {
            vendor,
            model,
            serial,
            bus_type,
            is_removable,
            size_bytes,
            sector_size,
        })
    }

    fn info_for(device_path: &str) -> Result<DeviceInfo, ForensicsError> {
        let wide = to_wide(device_path);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(win_err)?;

        let result = query_device_info(handle).map(|queried| {
            let display_name = queried
                .model
                .clone()
                .unwrap_or_else(|| device_path.to_string());
            DeviceInfo {
                device_id: device_path.to_string(),
                display_name,
                vendor: queried.vendor,
                model: queried.model,
                serial: queried.serial,
                bus_type: queried.bus_type,
                size_bytes: queried.size_bytes,
                sector_size: queried.sector_size,
                is_removable: queried.is_removable,
                // No known Windows equivalent of macOS's OSInternalMedia.
                is_os_reserved: false,
                // No snapshot concept exposed for Windows physical drives.
                is_snapshot: false,
                kind: DeviceKind::Physical,
                parent_device_id: None,
                // A volume GUID path (used for logical volumes below) is
                // already durable on its own -- see
                // `DeviceInfo::volume_uuid`'s doc comment.
                volume_uuid: None,
                // A whole physical drive has no filesystem of its own to
                // report -- same as macOS, where `diskutil info` on a
                // whole disk also has no `FilesystemName`. See
                // `info_for_volume` below for where this is actually
                // queried, on the logical volumes that do have one.
                filesystem_name: None,
                used_bytes: None,
                free_bytes: None,
            }
        });

        unsafe {
            let _ = CloseHandle(handle);
        }
        result
    }

    fn wide_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    /// A volume enumerated by `FindFirstVolumeW`/`FindNextVolumeW` and
    /// resolved back to a physical disk, opened directly (its GUID path
    /// is independently readable via `CreateFileW`, exactly like a macOS
    /// `/dev/rdiskXsY` volume node) -- no byte-offset math of our own
    /// needed, unlike a raw MBR/GPT partition entry. `None` if the volume
    /// has zero disk extents (a network drive or virtual disk not backed
    /// by any physical disk): there is no physical parent to nest it
    /// under, so it's silently skipped rather than shown as an orphan.
    fn info_for_volume(guid_path_trailing: &str) -> Option<DeviceInfo> {
        // `FindFirstVolumeW` returns the path with a trailing '\' (needed
        // by `GetVolumeInformationW` below); `CreateFileW` instead needs
        // the volume opened as an object, without that trailing slash.
        let guid_path = guid_path_trailing.trim_end_matches('\\');
        let wide = to_wide(guid_path);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .ok()?;

        let result = (|| {
            let mut extents_buffer = vec![0u8; size_of::<VOLUME_DISK_EXTENTS>() + 64];
            let mut extents_bytes_returned = 0u32;
            unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                    None,
                    0,
                    Some(extents_buffer.as_mut_ptr() as *mut c_void),
                    extents_buffer.len() as u32,
                    Some(&mut extents_bytes_returned),
                    None,
                )
                .ok()?;
            }
            let extents = unsafe { &*(extents_buffer.as_ptr() as *const VOLUME_DISK_EXTENTS) };
            if extents.NumberOfDiskExtents == 0 {
                return None;
            }
            let extent = extents.Extents[0];
            let parent_device_id = format!(r"\\.\PhysicalDrive{}", extent.DiskNumber);

            // `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` isn't volume-aware: sent on
            // a volume handle, Windows forwards it to the underlying
            // physical disk and returns that disk's *whole* size, not the
            // volume's own extent -- confirmed empirically in the VM (every
            // volume showed the disk's full size). The extent length from
            // `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` above is the volume's
            // actual byte length and is what belongs here; the geometry
            // query is only trustworthy for the other disk-level fields
            // (sector size, bus type, model, removability) that don't vary
            // between a disk and its volumes.
            let size_bytes = extent.ExtentLength.max(0) as u64;
            let queried = query_device_info(handle).ok();
            let sector_size = queried.as_ref().map(|q| q.sector_size).unwrap_or(512);
            let bus_type = queried.as_ref().and_then(|q| q.bus_type.clone());
            let is_removable = queried.as_ref().is_some_and(|q| q.is_removable);
            // The device queries above (`IOCTL_STORAGE_QUERY_PROPERTY` too,
            // same as the geometry one) forward through to the underlying
            // physical disk on a volume handle -- vendor/model/serial are
            // therefore the parent disk's, same as `bus_type` above.
            let vendor = queried.as_ref().and_then(|q| q.vendor.clone());
            let model = queried.as_ref().and_then(|q| q.model.clone());
            let serial = queried.as_ref().and_then(|q| q.serial.clone());

            // Drive letter (e.g. "C:\") first; falls back to the volume
            // label (e.g. "Data") for a volume with no assigned letter,
            // then to the GUID path itself.
            let mut path_names_buffer = vec![0u16; 260];
            let mut path_names_len = 0u32;
            let mounted_path = unsafe {
                GetVolumePathNamesForVolumeNameW(
                    PCWSTR(to_wide(guid_path_trailing).as_ptr()),
                    Some(&mut path_names_buffer),
                    &mut path_names_len,
                )
            }
            .ok()
            .and_then(|_| {
                let name = wide_to_string(&path_names_buffer);
                if name.is_empty() {
                    None
                } else {
                    Some(name)
                }
            });

            // One call fetches both the volume label (used as a
            // display-name fallback below, same as before) and the
            // filesystem name (`"NTFS"`, `"FAT32"`, `"exFAT"`, ...) --
            // queried through the OS's already-mounted filesystem driver,
            // not a raw device read, so it stays available even for a
            // volume raw reads can't touch. Always called (not only as a
            // display-name fallback) since the filesystem name is wanted
            // regardless of whether a drive letter is assigned.
            let mut label_buffer = vec![0u16; 260];
            let mut fs_name_buffer = vec![0u16; 260];
            let volume_info = unsafe {
                GetVolumeInformationW(
                    PCWSTR(to_wide(guid_path_trailing).as_ptr()),
                    Some(&mut label_buffer),
                    None,
                    None,
                    None,
                    Some(&mut fs_name_buffer),
                )
            }
            .is_ok();
            let label = volume_info
                .then(|| wide_to_string(&label_buffer))
                .filter(|s| !s.is_empty());
            let filesystem_name = volume_info
                .then(|| wide_to_string(&fs_name_buffer))
                .filter(|s| !s.is_empty());

            let display_name = mounted_path.or(label);

            // Same rationale as the filesystem name above: queries the
            // live mount driver, not the raw device. `free_bytes` is the
            // caller-available figure (matches macOS's `FreeSpace` and
            // Linux's `f_bavail`), not the raw total-free count, which can
            // include space reserved and inaccessible to the caller.
            let mut free_available = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;
            let (used_bytes, free_bytes) = unsafe {
                GetDiskFreeSpaceExW(
                    PCWSTR(to_wide(guid_path_trailing).as_ptr()),
                    Some(&mut free_available),
                    Some(&mut total_bytes),
                    Some(&mut total_free),
                )
            }
            .map(|_| {
                (
                    Some(total_bytes.saturating_sub(total_free)),
                    Some(free_available),
                )
            })
            .unwrap_or((None, None));

            Some(DeviceInfo {
                device_id: guid_path.to_string(),
                display_name: display_name.unwrap_or_else(|| guid_path.to_string()),
                vendor,
                model,
                serial,
                bus_type,
                size_bytes,
                sector_size,
                is_removable,
                is_os_reserved: false,
                is_snapshot: false,
                kind: DeviceKind::Logical,
                parent_device_id: Some(parent_device_id),
                // The volume GUID path (`guid_path`, above) is already a
                // durable identifier on its own on Windows -- see
                // `DeviceInfo::volume_uuid`'s doc comment.
                volume_uuid: None,
                filesystem_name,
                used_bytes,
                free_bytes,
            })
        })();

        unsafe {
            let _ = CloseHandle(handle);
        }
        result
    }

    fn list_volumes() -> Vec<DeviceInfo> {
        let mut volumes = Vec::new();
        let mut buf = [0u16; 50]; // "\\?\Volume{GUID}\" has a fixed known length
        let Ok(find_handle) = (unsafe { FindFirstVolumeW(&mut buf) }) else {
            return volumes;
        };
        loop {
            if let Some(info) = info_for_volume(&wide_to_string(&buf)) {
                volumes.push(info);
            }
            if unsafe { FindNextVolumeW(find_handle, &mut buf) }.is_err() {
                break;
            }
        }
        unsafe {
            let _ = FindVolumeClose(find_handle);
        }
        volumes
    }

    /// Every physical disk a volume (`\\?\Volume{...}` or `\\.\C:`, no
    /// trailing `\`) lies on: all its extents (a spanned volume has several).
    fn disks_of_volume(volume: &str) -> Option<Vec<String>> {
        let handle = unsafe {
            CreateFileW(
                PCWSTR(to_wide(volume).as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .ok()?;
        // Room for 64 extents; `DISK_EXTENT` is 24 bytes, after an 8-byte count.
        let mut buffer = vec![0u64; (8 + 64 * 24) / 8];
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                None,
                0,
                Some(buffer.as_mut_ptr() as *mut c_void),
                (buffer.len() * 8) as u32,
                Some(&mut returned),
                None,
            )
        }
        .is_ok();
        let _ = unsafe { CloseHandle(handle) };
        if !ok {
            return None;
        }
        let extents = unsafe { &*(buffer.as_ptr() as *const VOLUME_DISK_EXTENTS) };
        let count = (extents.NumberOfDiskExtents as usize).min(64);
        let first = extents.Extents.as_ptr();
        let mut disks: Vec<String> = (0..count)
            .map(|i| unsafe { *first.add(i) }.DiskNumber)
            .map(|n| format!(r"\\.\PhysicalDrive{n}"))
            .collect();
        disks.sort();
        disks.dedup();
        Some(disks)
    }

    pub fn physical_disks_of_device(device_id: &str) -> Option<Vec<String>> {
        if device_id
            .to_ascii_lowercase()
            .starts_with(r"\\.\physicaldrive")
        {
            return Some(vec![device_id.to_string()]);
        }
        disks_of_volume(device_id.trim_end_matches('\\'))
    }

    pub fn physical_disks_of_folder(dir: &std::path::Path) -> Option<Vec<String>> {
        let wide = to_wide(&dir.to_string_lossy());
        let mut root = vec![0u16; 1024];
        unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut root) }.ok()?;
        // DRIVE_REMOTE (4): a network share.
        if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == 4 {
            return Some(Vec::new());
        }
        let mut volume = vec![0u16; 64];
        unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(root.as_ptr()), &mut volume) }.ok()?;
        disks_of_volume(wide_to_string(&volume).trim_end_matches('\\'))
    }

    pub fn list_devices() -> Result<Vec<DeviceInfo>, ForensicsError> {
        let mut devices = Vec::new();
        for n in 0..MAX_PROBE_INDEX {
            let device_path = format!(r"\\.\PhysicalDrive{n}");
            if let Ok(info) = info_for(&device_path) {
                devices.push(info);
            }
        }
        devices.extend(list_volumes());
        Ok(devices)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::fs;
    use std::path::Path;

    use forensics_device_protocol::{DeviceInfo, DeviceKind};

    use crate::error::ForensicsError;

    const SYS_BLOCK: &str = "/sys/block";

    fn read_trimmed(path: impl AsRef<Path>) -> Option<String> {
        fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    // The kernel documents `/sys/block/<dev>/size` (and every partition
    // subdirectory's own `size`) as always expressed in 512-byte sectors,
    // regardless of the device's actual logical block size -- so this `*
    // 512` is correct even on a 4Kn drive, not an assumption tied to
    // `sector_size` below.
    fn read_size_bytes(path: impl AsRef<Path>) -> Option<u64> {
        Some(read_trimmed(path)?.parse::<u64>().ok()? * 512)
    }

    fn read_removable(disk_dir: &Path) -> bool {
        read_trimmed(disk_dir.join("removable")).as_deref() == Some("1")
    }

    // Every real disk (sd*, nvme*n*, vd*, mmcblk*, ...) exposes a `device`
    // symlink to its backing hardware; purely virtual block devices this
    // tool has no forensic interest in -- loopN, ramN -- don't. Filtering
    // on that symlink rather than a name-prefix allowlist means a bus type
    // not anticipated here is still picked up automatically.
    fn is_real_disk(name: &str) -> bool {
        !name.starts_with("loop")
            && !name.starts_with("ram")
            && Path::new(SYS_BLOCK).join(name).join("device").exists()
    }

    /// `/proc/mounts` octal-escapes whitespace and backslashes in paths
    /// (`\040` for a space, etc.) -- undone here so a mount point
    /// containing one (common on external/USB media: "My Passport", "USB
    /// DISK", ...) resolves to a real path `statvfs` can open instead of
    /// silently failing to match.
    fn unescape_octal(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            let octal: String = std::iter::from_fn(|| chars.next_if(|d| d.is_digit(8)))
                .take(3)
                .collect();
            match u8::from_str_radix(&octal, 8) {
                Ok(byte) if octal.len() == 3 => out.push(byte as char),
                _ => {
                    out.push('\\');
                    out.push_str(&octal);
                }
            }
        }
        out
    }

    /// Mount point + filesystem type for each currently-mounted block
    /// device, keyed by its device-node path exactly as `/proc/mounts`
    /// names it (e.g. `"/dev/sda1"`) -- the same unprivileged,
    /// mount-driver-backed source macOS's `diskutil info` reads
    /// filesystem metadata from, just a different OS API for it. An
    /// unmounted device is simply absent here, same as an unmounted macOS
    /// volume gets no `FilesystemName`/`FreeSpace` from `diskutil` either.
    fn mounts_by_device() -> HashMap<String, (String, String)> {
        let mut map = HashMap::new();
        let Ok(contents) = fs::read_to_string("/proc/mounts") else {
            return map;
        };
        for line in contents.lines() {
            let mut fields = line.split_whitespace();
            let (Some(device), Some(mount_point), Some(fstype)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            map.insert(
                unescape_octal(device),
                (unescape_octal(mount_point), fstype.to_string()),
            );
        }
        map
    }

    /// Used/free bytes for the filesystem mounted at `mount_point`, via
    /// the same `statvfs` syscall `df` itself uses -- queries the live
    /// mount driver, not the raw device, so (like `diskutil info` on
    /// macOS) this works even when the device itself is busy/locked for
    /// raw access. `free` is `f_bavail` (space available to an
    /// unprivileged user, matching `df`'s own "Avail" column and macOS's
    /// `FreeSpace`), not `f_bfree` (which includes root-reserved blocks).
    fn filesystem_usage(mount_point: &str) -> Option<(u64, u64)> {
        let c_path = std::ffi::CString::new(mount_point).ok()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return None;
        }
        let block_size = stat.f_frsize as u64;
        let used = (stat.f_blocks - stat.f_bfree) as u64 * block_size;
        let free = stat.f_bavail as u64 * block_size;
        Some((used, free))
    }

    /// Filesystem type + used/free bytes for `device_id`, if it's
    /// currently mounted -- `None`s otherwise. Used/free specifically
    /// needs a live mount (`statvfs` has nothing to query without one),
    /// unlike the type itself, which `udev_fs_type` below can still
    /// supply for an unmounted partition.
    fn filesystem_metadata(
        device_id: &str,
        mounts: &HashMap<String, (String, String)>,
    ) -> (Option<String>, Option<u64>, Option<u64>) {
        let Some((mount_point, fstype)) = mounts.get(device_id) else {
            return (None, None, None);
        };
        let (used, free) = filesystem_usage(mount_point).unzip();
        (Some(fstype.clone()), used, free)
    }

    /// Filesystem type from udev's cached blkid probe (`/run/udev/data`,
    /// populated when the device was enumerated, independent of whether
    /// it's currently mounted) -- the fallback for a partition that isn't
    /// mounted, where `/proc/mounts` has nothing to report at all (e.g. an
    /// EFI System Partition most distros never mount by default). Same
    /// unprivileged, no-raw-read-needed rationale as
    /// `label_by_device_name`'s reliance on the udev-populated
    /// `/dev/disk/by-label` farm. Prefers `ID_FS_VERSION` over the more
    /// generic `ID_FS_TYPE` when present -- for a FAT filesystem, udev's
    /// own blkid probe reports `ID_FS_TYPE=vfat` for every FAT12/16/32
    /// alike (that's the kernel driver name, not the on-disk format) but
    /// distinguishes them precisely via `ID_FS_VERSION` (e.g. `"FAT32"`);
    /// non-FAT filesystems have no `ID_FS_VERSION` line at all, so the
    /// fallback to `ID_FS_TYPE` (e.g. `"ext4"`, `"ntfs"`) covers those.
    fn udev_fs_type(disk_name: &str, part_name: &str) -> Option<String> {
        let dev_field = read_trimmed(
            Path::new(SYS_BLOCK)
                .join(disk_name)
                .join(part_name)
                .join("dev"),
        )?;
        let contents = fs::read_to_string(format!("/run/udev/data/b{dev_field}")).ok()?;
        let mut fs_type = None;
        for line in contents.lines() {
            if let Some(version) = line.strip_prefix("E:ID_FS_VERSION=") {
                return Some(version.to_string());
            }
            if let Some(ty) = line.strip_prefix("E:ID_FS_TYPE=") {
                fs_type = Some(ty.to_string());
            }
        }
        fs_type
    }

    /// Serial number from udev's cache, for busses (SATA/SCSI via `libata`)
    /// where `device/serial` isn't a plain sysfs file the way it is for
    /// NVMe/some virtio setups -- SCSI exposes it only as binary VPD page
    /// 0x80, but udev already decodes it into `ID_SERIAL_SHORT` (bare
    /// serial) / `ID_SERIAL` (vendor+model+serial), same cache file
    /// `udev_fs_type` reads for filesystem type.
    fn udev_serial(disk_name: &str) -> Option<String> {
        let dev_field = read_trimmed(Path::new(SYS_BLOCK).join(disk_name).join("dev"))?;
        let contents = fs::read_to_string(format!("/run/udev/data/b{dev_field}")).ok()?;
        let mut serial = None;
        for line in contents.lines() {
            if let Some(short) = line.strip_prefix("E:ID_SERIAL_SHORT=") {
                return Some(short.to_string());
            }
            if let Some(full) = line.strip_prefix("E:ID_SERIAL=") {
                serial = Some(full.to_string());
            }
        }
        serial
    }

    /// Best-effort label lookup via the udev-populated `/dev/disk/by-label`
    /// symlink farm -- reading a symlink's target needs no privilege,
    /// unlike `blkid`, which typically needs read access to the block
    /// device itself to parse a filesystem's label.
    fn label_by_device_name() -> HashMap<String, String> {
        let mut map = HashMap::new();
        let Ok(entries) = fs::read_dir("/dev/disk/by-label") else {
            return map;
        };
        for entry in entries.flatten() {
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            let (Some(dev_name), Some(label)) = (
                target.file_name().and_then(|n| n.to_str()),
                entry.file_name().to_str().map(str::to_string),
            ) else {
                continue;
            };
            map.insert(dev_name.to_string(), label);
        }
        map
    }

    /// Best-effort, inferred from where `device` (a whole disk's symlink
    /// to its backing hardware) resolves to in sysfs -- there is no single
    /// sysfs field that names the bus directly the way macOS's
    /// `BusProtocol`/Windows' `STORAGE_DEVICE_DESCRIPTOR` do.
    fn bus_type_for(disk_name: &str) -> Option<String> {
        if disk_name.starts_with("nvme") {
            return Some("NVMe".to_string());
        }
        let real = fs::canonicalize(Path::new(SYS_BLOCK).join(disk_name).join("device")).ok()?;
        let path_str = real.to_string_lossy();
        if path_str.contains("/usb") {
            Some("USB".to_string())
        } else if path_str.contains("/ata") {
            Some("SATA".to_string())
        } else if path_str.contains("/virtio") {
            Some("Virtio".to_string())
        } else if path_str.contains("/mmc") {
            Some("MMC".to_string())
        } else {
            None
        }
    }

    fn disk_info(
        disk_name: &str,
        labels: &HashMap<String, String>,
        mounts: &HashMap<String, (String, String)>,
    ) -> Option<DeviceInfo> {
        let disk_dir = Path::new(SYS_BLOCK).join(disk_name);
        let sector_size = read_trimmed(disk_dir.join("queue/logical_block_size"))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(512);
        let size_bytes = read_size_bytes(disk_dir.join("size"))?;
        let model = read_trimmed(disk_dir.join("device/model"));
        let display_name = model
            .clone()
            .or_else(|| labels.get(disk_name).cloned())
            .unwrap_or_else(|| format!("/dev/{disk_name}"));
        let device_id = format!("/dev/{disk_name}");
        let (filesystem_name, used_bytes, free_bytes) = filesystem_metadata(&device_id, mounts);

        Some(DeviceInfo {
            device_id,
            display_name,
            // Standard sysfs attribute alongside `device/model`, e.g.
            // `"ATA"` for a SATA drive or a real manufacturer name for
            // some NVMe/USB devices -- distinct files, not split from one
            // combined string the way Windows' `STORAGE_DEVICE_DESCRIPTOR`
            // requires.
            vendor: read_trimmed(disk_dir.join("device/vendor")),
            model,
            serial: read_trimmed(disk_dir.join("device/serial")).or_else(|| udev_serial(disk_name)),
            bus_type: bus_type_for(disk_name),
            size_bytes,
            sector_size,
            is_removable: read_removable(&disk_dir),
            kind: DeviceKind::Physical,
            parent_device_id: None,
            is_os_reserved: false,
            is_snapshot: false,
            // No stable-UUID lookup implemented yet on Linux (would mirror
            // reading `/dev/disk/by-uuid`, same pattern as the existing
            // `/dev/disk/by-label` label lookup) -- see
            // `DeviceInfo::volume_uuid`'s doc comment; not needed for the
            // macOS remount-renumbering issue this field was added for.
            volume_uuid: None,
            filesystem_name,
            used_bytes,
            free_bytes,
        })
    }

    fn partition_info(
        disk_name: &str,
        part_name: &str,
        disk_sector_size: u32,
        disk_is_removable: bool,
        labels: &HashMap<String, String>,
        mounts: &HashMap<String, (String, String)>,
    ) -> Option<DeviceInfo> {
        let part_dir = Path::new(SYS_BLOCK).join(disk_name).join(part_name);
        let size_bytes = read_size_bytes(part_dir.join("size"))?;
        let display_name = labels
            .get(part_name)
            .cloned()
            .unwrap_or_else(|| format!("/dev/{part_name}"));
        let device_id = format!("/dev/{part_name}");
        let (mounted_filesystem_name, used_bytes, free_bytes) =
            filesystem_metadata(&device_id, mounts);
        let filesystem_name =
            mounted_filesystem_name.or_else(|| udev_fs_type(disk_name, part_name));

        Some(DeviceInfo {
            device_id,
            display_name,
            vendor: None,
            model: None,
            serial: None,
            bus_type: None,
            size_bytes,
            sector_size: disk_sector_size,
            is_removable: disk_is_removable,
            kind: DeviceKind::Logical,
            parent_device_id: Some(format!("/dev/{disk_name}")),
            is_os_reserved: false,
            is_snapshot: false,
            volume_uuid: None,
            filesystem_name,
            used_bytes,
            free_bytes,
        })
    }

    fn trailing_number(s: &str) -> u32 {
        let digits: String = s.chars().rev().take_while(|c| c.is_ascii_digit()).collect();
        digits
            .chars()
            .rev()
            .collect::<String>()
            .parse()
            .unwrap_or(0)
    }

    /// The whole disks under block device `name` (`/sys/class/block/<name>`):
    /// a partition's disk, the disks under a device-mapper or md device
    /// (`slaves/`), the device itself otherwise.
    fn disks_under(name: &str, depth: u32, out: &mut Vec<String>) -> Option<()> {
        if depth > 16 {
            return None;
        }
        let dir = Path::new("/sys/class/block").join(name);
        if !dir.exists() {
            return None; // Not a block device (an image file...).
        }
        let slaves: Vec<String> = fs::read_dir(dir.join("slaves"))
            .map(|e| {
                e.flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();
        if !slaves.is_empty() {
            for slave in slaves {
                disks_under(&slave, depth + 1, out)?;
            }
        } else if dir.join("partition").exists() {
            let real = fs::canonicalize(&dir).ok()?;
            let disk = real.parent()?.file_name()?.to_str()?;
            out.push(format!("/dev/{disk}"));
        } else {
            out.push(format!("/dev/{name}"));
        }
        Some(())
    }

    /// The source of the mount holding `dir` (`/proc/self/mountinfo`: the
    /// longest mount point above it).
    fn mount_source(dir: &Path) -> Option<String> {
        let dir = fs::canonicalize(dir).ok()?;
        let unescape = |s: &str| {
            s.replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\134", "\\")
        };
        let info = fs::read_to_string("/proc/self/mountinfo").ok()?;
        info.lines()
            .filter_map(|line| {
                let (left, right) = line.split_once(" - ")?;
                let point = unescape(left.split(' ').nth(4)?);
                let source = unescape(right.split(' ').nth(1)?);
                dir.starts_with(&point).then_some((point.len(), source))
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, source)| source)
    }

    pub fn physical_disks_of_device(device_id: &str) -> Option<Vec<String>> {
        let real = fs::canonicalize(device_id).ok()?;
        let name = real.file_name()?.to_str()?;
        let mut out = Vec::new();
        disks_under(name, 0, &mut out)?;
        out.dedup();
        Some(out)
    }

    /// udev's record of the partition (`ID_PART_ENTRY_TYPE`), readable by anyone.
    pub fn partition_type_guid(device_id: &str) -> Option<String> {
        let real = fs::canonicalize(device_id).ok()?;
        let name = real.file_name()?.to_str()?;
        let dev = fs::read_to_string(format!("/sys/class/block/{name}/dev")).ok()?;
        let data = fs::read_to_string(format!("/run/udev/data/b{}", dev.trim())).ok()?;
        data.lines()
            .find_map(|l| l.strip_prefix("E:ID_PART_ENTRY_TYPE="))
            .map(|g| g.trim().to_ascii_uppercase())
    }

    pub fn physical_disks_of_folder(dir: &Path) -> Option<Vec<String>> {
        use std::os::unix::fs::MetadataExt;
        let dev = fs::metadata(dir).ok()?.dev();
        let (major, minor) = (libc::major(dev), libc::minor(dev));
        let Ok(real) = fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")) else {
            // Btrfs, overlay, a share: an anonymous device number -- the
            // mount's own source then says (`/dev/sda2`, `server:/x`).
            let source = mount_source(dir)?;
            return match source.starts_with("/dev/") {
                true => physical_disks_of_device(&source),
                false => Some(Vec::new()),
            };
        };
        let name = real.file_name()?.to_str()?;
        let mut out = Vec::new();
        disks_under(name, 0, &mut out)?;
        out.dedup();
        Some(out)
    }

    pub fn list_devices() -> Result<Vec<DeviceInfo>, ForensicsError> {
        let labels = label_by_device_name();
        let mounts = mounts_by_device();
        let mut devices = Vec::new();

        let Ok(entries) = fs::read_dir(SYS_BLOCK) else {
            return Ok(devices);
        };
        let mut disk_names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| is_real_disk(name))
            .collect();
        disk_names.sort();

        for disk_name in &disk_names {
            let Some(disk) = disk_info(disk_name, &labels, &mounts) else {
                continue;
            };
            let disk_sector_size = disk.sector_size;
            let disk_is_removable = disk.is_removable;
            devices.push(disk);

            let disk_dir = Path::new(SYS_BLOCK).join(disk_name);
            let Ok(part_entries) = fs::read_dir(&disk_dir) else {
                continue;
            };
            let mut part_names: Vec<String> = part_entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|name| disk_dir.join(name).join("partition").exists())
                .collect();
            part_names.sort_by_key(|name| trailing_number(name));

            for part_name in &part_names {
                if let Some(part) = partition_info(
                    disk_name,
                    part_name,
                    disk_sector_size,
                    disk_is_removable,
                    &labels,
                    &mounts,
                ) {
                    devices.push(part);
                }
            }
        }

        Ok(devices)
    }
}

#[cfg(test)]
mod tests {
    /// The temporary folder lies on a physical disk the listing knows, and
    /// that disk is its own: what an acquisition compares to refuse writing
    /// an image onto the disk it reads.
    #[test]
    fn a_folders_disk_is_found_and_is_a_disk_of_its_own() {
        for dir in [std::env::temp_dir(), std::env::current_dir().unwrap()] {
            let found = super::physical_disks_of_folder(&dir);
            eprintln!("{} -> {found:?}", dir.display());
            // `None`: an unsupported OS; empty: a share, a RAM disk.
            for disk in found.unwrap_or_default() {
                assert_eq!(
                    super::physical_disks_of_device(&disk),
                    Some(vec![disk.clone()])
                );
            }
        }
    }
}
