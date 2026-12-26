//! `SYSTEM`: the time zone, services and drivers, the application
//! compatibility cache, USB storage history, network interfaces and the
//! computer's name. Everything sits under the control set the system booted
//! with (`Select\Current`).

use super::{current_control_set, filetime_value, put, Ctx};
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};

fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u)
}

pub(super) fn timezone(c: &Ctx) -> Vec<NewArtifact> {
    let path = format!(
        "{}\\Control\\TimeZoneInformation",
        current_control_set(c.hive)
    );
    let Some(key) = c.hive.key(&path) else {
        return Vec::new();
    };
    let mut row = c.row("timezone", &path, &key);
    let name = c
        .text(&key, "TimeZoneKeyName")
        .or_else(|| c.text(&key, "StandardName"));
    row.title = name.clone();
    put(&mut row, "timezone", name);
    put(&mut row, "standard_name", c.text(&key, "StandardName"));
    put(&mut row, "daylight_name", c.text(&key, "DaylightName"));
    // Biases are signed minutes west of UTC.
    let signed = |n: &str| {
        c.hive
            .value(&key, n)
            .and_then(|v| v.as_u32())
            .map(|b| i64::from(b as i32))
    };
    put(&mut row, "bias", signed("Bias"));
    put(&mut row, "active_bias", signed("ActiveTimeBias"));
    put(
        &mut row,
        "dst_disabled",
        c.number(&key, "DynamicDaylightTimeDisabled")
            .map(|n| if n == 0 { "no" } else { "yes" }),
    );
    put(&mut row, "changed", key.last_written.clone());
    vec![row]
}

const START: [&str; 5] = ["Boot", "System", "Automatic", "Manual", "Disabled"];

fn service_type(t: u64) -> String {
    let mut parts = Vec::new();
    for (bit, name) in [
        (0x1, "kernel driver"),
        (0x2, "file system driver"),
        (0x10, "own process"),
        (0x20, "shared process"),
        (0x100, "interactive"),
    ] {
        if t & bit != 0 {
            parts.push(name);
        }
    }
    if parts.is_empty() {
        t.to_string()
    } else {
        parts.join(", ")
    }
}

pub(super) fn services(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!("{}\\Services", current_control_set(c.hive));
    let Some(root) = c.hive.key(&base) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for svc in c.hive.subkeys(&root) {
        // Groups and settings keys have no Start: not services.
        let Some(start) = c.number(&svc, "Start") else {
            continue;
        };
        let path = format!("{base}\\{}", svc.name);
        let mut row = c.row("system_services", &path, &svc);
        row.title = Some(svc.name.clone());
        put(&mut row, "name", Some(svc.name.clone()));
        put(&mut row, "display_name", c.text(&svc, "DisplayName"));
        put(&mut row, "description", c.text(&svc, "Description"));
        put(&mut row, "image_path", c.text(&svc, "ImagePath"));
        put(
            &mut row,
            "start_type",
            Some(
                START
                    .get(start as usize)
                    .map_or(start.to_string(), |s| (*s).to_string()),
            ),
        );
        put(
            &mut row,
            "service_type",
            c.number(&svc, "Type").map(service_type),
        );
        put(&mut row, "account", c.text(&svc, "ObjectName"));
        put(
            &mut row,
            "service_dll",
            c.hive
                .subkey(&svc, "Parameters")
                .and_then(|p| c.text(&p, "ServiceDll")),
        );
        put(&mut row, "last_written", svc.last_written.clone());
        rows.push(row);
    }
    rows
}

/// The application compatibility cache: programs Windows saw run (or just
/// browsed to), most recent first, with the file's last modification time.
/// Windows 8.1 / 10 / 11 (`10ts` entries, checked on a real Windows 11 and
/// a real 8.1 hive), Windows 7 / 2008 R2 (`0xBADC0FEE`, 32 and 64 bits) and Windows XP
/// (`0xDEADBEEF`) -- these two from the published layouts (Mandiant's
/// ShimCacheParser, libyal's winreg-kb), **unverified on a real hive**.
/// Windows 8.0 (`00ts`) and Vista / 2003 (`0xBADC0FFE`) are not read.
pub(super) fn shim_cache(c: &Ctx) -> Vec<NewArtifact> {
    // Windows XP keeps it one level lower, in `AppCompatibility`.
    let set = current_control_set(c.hive);
    let Some((path, key)) = [
        format!("{set}\\Control\\Session Manager\\AppCompatCache"),
        format!("{set}\\Control\\Session Manager\\AppCompatibility"),
    ]
    .into_iter()
    .find_map(|p| c.hive.key(&p).map(|k| (p, k))) else {
        return Vec::new();
    };
    let Some(v) = c.hive.value(&key, "AppCompatCache") else {
        return Vec::new();
    };
    // What only XP's entries have: the file's size and the cache's own time.
    let mut extra: Vec<(Option<u64>, Option<String>)> = Vec::new();
    let entries = match le32(&v.data, 0) {
        Some(SHIM_WIN7) => shim_win7(&v.data),
        Some(SHIM_XP) => {
            let rich = xp_entries(&v.data);
            extra = rich.iter().map(|e| (e.2, e.3.clone())).collect();
            rich.into_iter().map(|e| (e.0, e.1)).collect()
        }
        _ => shim_win10(&v.data),
    };
    entries
        .into_iter()
        .enumerate()
        .map(|(i, (p, modified))| {
            let mut row = c.row("shim_cache", &path, &key);
            row.occurred = modified.clone();
            row.origin_locator = Some(format!("{}\\{} (entry {})", c.name, path, i + 1));
            row.title = Some(p.clone());
            put(&mut row, "position", Some(i as u64 + 1));
            put(&mut row, "path", Some(p));
            put(&mut row, "last_modified", modified);
            if let Some((size, update)) = extra.get(i) {
                put(&mut row, "size", *size);
                put(&mut row, "last_update", update.clone());
            }
            row
        })
        .collect()
}

const SHIM_WIN7: u32 = 0xBADC_0FEE;
const SHIM_XP: u32 = 0xDEAD_BEEF;
/// Entries read at most (Windows keeps 96 to 1 024).
const SHIM_MAX: usize = 100_000;

/// A path as the cache stores it: UTF-16, the NT prefix `\??\` dropped.
fn shim_path(raw: &[u8]) -> String {
    let p = utf16(raw);
    p.strip_prefix("\\??\\").unwrap_or(&p).to_string()
}

/// Windows 8.1 / 10 / 11: a header whose first word is its own size, then
/// `10ts` entries (signature, 4 bytes, body size, path, FILETIME).
pub(super) fn shim_win10(d: &[u8]) -> Vec<(String, Option<String>)> {
    // Windows 8.1 has a 128-byte header that starts with zeros, and a
    // 16-bit package length between the path and the flags (verified on a
    // real 8.1 SYSTEM hive, 565 entries); 10 and 11 start with their own size.
    let (header, win81) = match le32(d, 0) {
        Some(0) if d.get(128..132) == Some(b"10ts") => (128, true),
        Some(h) if (0x30..=0x80).contains(&(h as usize)) => (h as usize, false),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut at = header;
    while d.get(at..at + 4) == Some(b"10ts") && out.len() < SHIM_MAX {
        let Some(size) = le32(d, at + 8).map(|s| s as usize) else {
            break;
        };
        let Some(body) = d.get(at + 12..at + 12 + size) else {
            break;
        };
        let (Some(plen), true) = (le16(body, 0).map(|p| p as usize), body.len() >= 10) else {
            break;
        };
        let Some(raw) = body.get(2..2 + plen) else {
            break;
        };
        // After the path: [8.1: the package length], insertion flags, shim
        // flags, then the file's last modification.
        let modified_at = if win81 { 2 + plen + 2 + 8 } else { 2 + plen };
        let modified = le64(body, modified_at).and_then(filetime_utc);
        // A packaged (UWP) app's entry is a record, its fields tab-separated.
        out.push((utf16(raw).replace('\t', " | "), modified));
        at += 12 + size;
    }
    out
}

/// Windows 7 / 2008 R2: a 128-byte header (signature, entry count, the
/// most-recent-first order of the first entries), then fixed entries --
/// 32 bytes on a 32-bit system (path length, maximum length, path offset
/// u32, FILETIME, flags, data size and offset u32), 48 on a 64-bit one (the
/// same with 4 bytes of padding after the lengths and u64 offsets and
/// size). The path lives elsewhere in the value, at its offset. The first
/// entry tells the two apart: the word after the lengths is padding (zero)
/// on 64 bits, an offset on 32.
pub(super) fn shim_win7(d: &[u8]) -> Vec<(String, Option<String>)> {
    const HEADER: usize = 128;
    let count = le32(d, 4).map_or(0, |n| (n as usize).min(SHIM_MAX));
    let x64 = le32(d, HEADER + 4) == Some(0);
    let size = if x64 { 48 } else { 32 };
    let mut out = Vec::new();
    for i in 0..count {
        let at = HEADER + i * size;
        let Some(len) = le16(d, at).map(usize::from) else {
            break;
        };
        let (offset, filetime) = if x64 {
            (le64(d, at + 8), le64(d, at + 16))
        } else {
            (le32(d, at + 4).map(u64::from), le64(d, at + 8))
        };
        let Some(raw) = offset
            .and_then(|o| usize::try_from(o).ok())
            .and_then(|o| d.get(o..o.checked_add(len)?))
        else {
            continue;
        };
        out.push((shim_path(raw), filetime.and_then(filetime_utc)));
    }
    out
}

/// Windows XP: a 400-byte header (signature, entry count), then 552-byte
/// entries: the path (528 bytes of UTF-16, zero padded), the file's last
/// modification FILETIME, its size, and when the cache last updated it.
/// Checked on a real XP SP3 SYSTEM hive (96 entries, the last update falling
/// on the days the machine was used).
#[cfg(test)]
pub(super) fn shim_xp(d: &[u8]) -> Vec<(String, Option<String>)> {
    xp_entries(d).into_iter().map(|e| (e.0, e.1)).collect()
}

/// Path, last modification, size, last update.
type XpEntry = (String, Option<String>, Option<u64>, Option<String>);

fn xp_entries(d: &[u8]) -> Vec<XpEntry> {
    const HEADER: usize = 400;
    const ENTRY: usize = 552;
    let count = le32(d, 4).map_or(0, |n| (n as usize).min(SHIM_MAX));
    let mut out = Vec::new();
    for i in 0..count {
        let at = HEADER + i * ENTRY;
        let Some(e) = d.get(at..at + ENTRY) else {
            break;
        };
        let end = e[..528]
            .chunks_exact(2)
            .position(|c| c == [0, 0])
            .map_or(528, |p| p * 2);
        out.push((
            shim_path(&e[..end]),
            le64(e, 528).and_then(filetime_utc),
            le64(e, 536),
            le64(e, 544).and_then(filetime_utc),
        ));
    }
    out
}

/// USB storage devices that were plugged in (`USBSTOR`), USB 3 drives driven
/// by UASP (listed under `SCSI`, never `USBSTOR`) and USB devices of any
/// kind (`USB`), with when they were first and last connected. Every control
/// set is read -- a device may only be known to an older one -- the current
/// one first so that it wins over the others for the same instance.
pub(super) fn devices(c: &Ctx) -> Vec<NewArtifact> {
    let current = current_control_set(c.hive);
    let mut sets = vec![current.clone()];
    if let Some(root) = c.hive.root() {
        sets.extend(
            c.hive
                .subkeys(&root)
                .into_iter()
                .map(|k| k.name)
                .filter(|n| n.starts_with("ControlSet") && *n != current),
        );
    }
    let mut seen = std::collections::HashSet::new();
    let mut rows = Vec::new();
    // `83da6326-...\0064..0067`: install, first install, last arrival and
    // last removal (each a key whose default value is a FILETIME).
    let stamp = |inst: &crate::registry::Key, id: &str| -> Option<String> {
        let props = c.hive.subkey(inst, "Properties")?;
        let guid = c
            .hive
            .subkey(&props, "{83da6326-97a6-4088-9453-a1923f573b29}")?;
        let k = c.hive.subkey(&guid, id)?;
        c.hive.value(&k, "").and_then(|v| filetime_value(&v))
    };
    for (cs, (bus, root_name)) in sets.iter().flat_map(|cs| {
        [("USBSTOR", "USBSTOR"), ("UASP", "SCSI"), ("USB", "USB")]
            .into_iter()
            .map(move |b| (cs, b))
    }) {
        let base = format!("{cs}\\Enum\\{root_name}");
        let Some(root) = c.hive.key(&base) else {
            continue;
        };
        for dev in c.hive.subkeys(&root) {
            for inst in c.hive.subkeys(&dev) {
                // SCSI lists every disk: keep those a USB attached-SCSI driver serves.
                if bus == "UASP" && c.text(&inst, "Service").as_deref() != Some("UASPStor") {
                    continue;
                }
                if !seen.insert((bus, dev.name.clone(), inst.name.clone())) {
                    continue;
                }
                let path = format!("{base}\\{}\\{}", dev.name, inst.name);
                let mut row = c.row("connected_devices", &path, &inst);
                let friendly = c.text(&inst, "FriendlyName");
                // `Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00` / `VID_0781&PID_5581`.
                let part = |tag: &str| {
                    dev.name
                        .split('&')
                        .find_map(|p| p.strip_prefix(tag))
                        .map(|s| s.replace('_', " "))
                };
                row.title = friendly.clone().or_else(|| Some(dev.name.clone()));
                put(&mut row, "bus", Some(bus));
                put(
                    &mut row,
                    "friendly_name",
                    friendly.or_else(|| c.text(&inst, "DeviceDesc")),
                );
                put(&mut row, "vendor", part("Ven_").or_else(|| part("VID_")));
                put(&mut row, "product", part("Prod_").or_else(|| part("PID_")));
                put(&mut row, "revision", part("Rev_"));
                put(&mut row, "serial", Some(inst.name.clone()));
                put(&mut row, "class", c.text(&inst, "Class"));
                put(&mut row, "hardware_id", c.text(&inst, "HardwareID"));
                put(&mut row, "container_id", c.text(&inst, "ContainerID"));
                let first = stamp(&inst, "0065").or_else(|| stamp(&inst, "0064"));
                let last = stamp(&inst, "0066");
                row.occurred = last
                    .clone()
                    .or_else(|| first.clone())
                    .or(inst.last_written.clone());
                put(&mut row, "first_connected", first);
                put(&mut row, "last_connected", last);
                put(&mut row, "last_removed", stamp(&inst, "0067"));
                rows.push(row);
            }
        }
    }
    rows
}

/// A TCP/IP interface: addresses, gateway, DHCP lease.
pub(super) fn interfaces(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!(
        "{}\\Services\\Tcpip\\Parameters\\Interfaces",
        current_control_set(c.hive)
    );
    let Some(root) = c.hive.key(&base) else {
        return Vec::new();
    };
    let unix = |k: &crate::registry::Key, n: &str| {
        c.number(k, n)
            .filter(|&t| t > 0)
            .and_then(|t| crate::dates::text(t as i64))
    };
    let mut rows = Vec::new();
    for itf in c.hive.subkeys(&root) {
        let path = format!("{base}\\{}", itf.name);
        let mut row = c.row("networking", &path, &itf);
        let ip = c
            .text(&itf, "DhcpIPAddress")
            .or_else(|| c.text(&itf, "IPAddress"))
            .filter(|ip| ip != "0.0.0.0");
        let lease = unix(&itf, "LeaseObtainedTime");
        if ip.is_none() && lease.is_none() {
            continue;
        }
        row.occurred = lease.clone().or(itf.last_written.clone());
        row.title = ip.clone();
        put(&mut row, "net_type", Some("interface"));
        put(&mut row, "name", Some(itf.name.clone()));
        put(&mut row, "ip_address", ip);
        put(
            &mut row,
            "subnet_mask",
            c.text(&itf, "DhcpSubnetMask")
                .or_else(|| c.text(&itf, "SubnetMask")),
        );
        put(
            &mut row,
            "gateway",
            c.text(&itf, "DhcpDefaultGateway")
                .or_else(|| c.text(&itf, "DefaultGateway")),
        );
        put(&mut row, "dhcp_server", c.text(&itf, "DhcpServer"));
        put(
            &mut row,
            "dns",
            c.text(&itf, "DhcpNameServer")
                .or_else(|| c.text(&itf, "NameServer")),
        );
        put(
            &mut row,
            "domain",
            c.text(&itf, "DhcpDomain")
                .or_else(|| c.text(&itf, "Domain")),
        );
        put(&mut row, "lease_obtained", lease);
        put(
            &mut row,
            "lease_terminates",
            unix(&itf, "LeaseTerminatesTime"),
        );
        rows.push(row);
    }
    rows
}

/// The computer's name and when it was last shut down properly.
pub(super) fn os_info(c: &Ctx) -> Vec<NewArtifact> {
    let cs = current_control_set(c.hive);
    let name_path = format!("{cs}\\Control\\ComputerName\\ComputerName");
    let Some(name_key) = c.hive.key(&name_path) else {
        return Vec::new();
    };
    let mut row = c.row("os_info", &name_path, &name_key);
    let name = c.text(&name_key, "ComputerName");
    row.title = name.clone();
    put(&mut row, "computer_name", name);
    let shutdown = c
        .hive
        .key(&format!("{cs}\\Control\\Windows"))
        .and_then(|k| c.hive.value(&k, "ShutdownTime"))
        .and_then(|v| filetime_value(&v));
    row.occurred = shutdown.clone().or(row.occurred);
    put(&mut row, "last_shutdown", shutdown);
    vec![row]
}

/// BAM and DAM, the Background / Desktop Activity Moderators: for each user
/// (a SID) the programs they ran, with the time each last ran -- the value's
/// name is the program's device path (`\Device\HarddiskVolume3\...`) and its
/// first eight bytes a FILETIME. Windows 10 1809 and later keep them under
/// `State\UserSettings`, 1709 to 1803 under `UserSettings`; BAM trims what is
/// older than a week or so, DAM is the desktop twin.
/// `Session Manager\KnownDLLs`: the DLLs Windows maps once and hands to every
/// process, so that a copy placed beside a program is not loaded instead of
/// the system's (a list that is also where a planted DLL would be added). One
/// row for each value, with the folders the key names for them
/// (`DllDirectory`, `DllDirectory32`) when it does.
pub(super) fn known_dlls(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!(
        "{}\\Control\\Session Manager\\KnownDLLs",
        current_control_set(c.hive)
    );
    let Some(key) = c.hive.key(&base) else {
        return Vec::new();
    };
    let (dir, dir32) = (c.text(&key, "DllDirectory"), c.text(&key, "DllDirectory32"));
    c.hive
        .values(&key)
        .into_iter()
        .filter(|v| {
            !v.name.eq_ignore_ascii_case("DllDirectory")
                && !v.name.eq_ignore_ascii_case("DllDirectory32")
        })
        .filter_map(|v| {
            let file = v.as_string().filter(|s| !s.is_empty())?;
            let mut row = c.row("known_dlls", &base, &key);
            row.origin_locator = Some(format!("{}\\{base}\\{}", c.name, v.name));
            row.title = Some(file.clone());
            put(&mut row, "file_name", Some(file));
            put(&mut row, "dll_directory", dir.clone());
            put(&mut row, "dll_directory32", dir32.clone());
            put(&mut row, "key_modified", key.last_written.clone());
            Some(row)
        })
        .collect()
}

pub(super) fn bam(c: &Ctx) -> Vec<NewArtifact> {
    let cs = current_control_set(c.hive);
    let mut rows = Vec::new();
    for (service, source) in [("bam", "BAM"), ("dam", "DAM")] {
        for sub in ["State\\UserSettings", "UserSettings"] {
            let base = format!("{cs}\\Services\\{service}\\{sub}");
            let Some(root) = c.hive.key(&base) else {
                continue;
            };
            for user in c.hive.subkeys(&root) {
                if !user.name.starts_with("S-1-") {
                    continue;
                }
                let path = format!("{base}\\{}", user.name);
                for v in c.hive.values(&user) {
                    // `Version` and `SequenceNumber` are four-byte counters.
                    let Some(last) = (v.data.len() >= 8).then(|| filetime_value(&v)).flatten()
                    else {
                        continue;
                    };
                    let mut row = c.row("bam", &path, &user);
                    row.occurred = Some(last.clone());
                    row.origin_locator = Some(format!("{}\\{path}\\{}", c.name, v.name));
                    row.title = Some(v.name.clone());
                    put(&mut row, "path", Some(v.name.clone()));
                    put(&mut row, "last_execution", Some(last));
                    put(&mut row, "sid", Some(user.name.clone()));
                    put(&mut row, "source", Some(source));
                    rows.push(row);
                }
            }
        }
    }
    rows
}
