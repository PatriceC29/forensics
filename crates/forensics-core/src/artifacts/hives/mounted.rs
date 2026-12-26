//! What the system's own record of mounted volumes says about a volume GUID:
//! `SYSTEM\MountedDevices` keeps, for each volume (`\??\Volume{GUID}`) and
//! each drive letter (`\DosDevices\E:`), a piece of identification -- a GPT
//! partition (`DMIO:ID:` and the partition's GUID), an MBR partition (the disk
//! signature and the offset), or the device itself (a PnP path, or the name
//! of a VeraCrypt volume). A letter and a volume with the same identification
//! are the same volume. The user's `MountPoints2` only has the GUID.

use std::collections::HashMap;
use std::sync::Arc;

use super::Input;
use crate::datasource::DataSource;
use crate::registry::Hive;

/// The SYSTEM hive of the volume an `NTUSER.DAT` was found in.
const SYSTEM_HIVE: &str = "/Windows/System32/config/SYSTEM";
const SOFTWARE_HIVE: &str = "/Windows/System32/config/SOFTWARE";

#[derive(Default)]
pub(super) struct Mounted {
    /// `{guid}` in lower case to what is known of the volume.
    volumes: HashMap<String, Volume>,
}

/// What the system's records say of one volume.
pub(super) struct Volume {
    /// `E:`, when a letter has the same identification.
    pub letter: Option<String>,
    pub description: String,
    /// The volume's name (`Windows Search\VolumeInfoCache`, by letter).
    pub label: Option<String>,
}

impl Mounted {
    pub fn get(&self, guid: &str) -> Option<&Volume> {
        self.volumes.get(&guid.to_ascii_lowercase())
    }
}

/// A hive of the volume's `config` folder, with its transaction logs.
pub(in crate::artifacts) fn open(input: &Input, path: &str) -> Option<Hive> {
    let source = (input.sibling)(path)?;
    let logs: Vec<Arc<dyn DataSource>> = [".LOG1", ".LOG2", ".LOG"]
        .iter()
        .filter_map(|ext| (input.sibling)(&format!("{path}{ext}")))
        .collect();
    let log_refs: Vec<&dyn DataSource> = logs.iter().map(|l| l.as_ref()).collect();
    Hive::open_with_logs(source.as_ref(), &log_refs).ok()
}

/// The volume's SYSTEM and SOFTWARE hives, read; nothing when the volume has
/// none (the file is elsewhere, or is not a Windows volume).
pub(super) fn load(input: &Input) -> Mounted {
    let Some(system) = open(input, SYSTEM_HIVE) else {
        return Mounted::default();
    };
    let software = open(input, SOFTWARE_HIVE);
    let labels = software.as_ref().map(labels).unwrap_or_default();
    let portable = software.as_ref().map(portable).unwrap_or_default();
    from_hive(&system, &labels, &portable)
}

/// What Windows Portable Devices calls the volumes it saw (a removable drive
/// is one), by volume GUID in lower case: the drive letter (`D:\`) or the
/// volume's name. The keys of `Devices` are `SWD#WPDBUSENUM#{volume GUID}#...`
/// (Windows 10; Windows 7's name the USB device instead, with no GUID).
fn portable(software: &Hive) -> HashMap<String, String> {
    let Some(root) = software.key("Microsoft\\Windows Portable Devices\\Devices") else {
        return HashMap::new();
    };
    software
        .subkeys(&root)
        .iter()
        .filter_map(|k| {
            let rest = k.name.split_once("WPDBUSENUM#")?.1;
            let guid = rest.get(..rest.find('}')? + 1)?;
            let name = software.value(k, "FriendlyName")?.display();
            (guid.starts_with('{') && !name.trim().is_empty())
                .then(|| (guid.to_ascii_lowercase(), name))
        })
        .collect()
}

/// The names Windows Search keeps of the volumes it indexes, by letter.
fn labels(software: &Hive) -> HashMap<String, String> {
    let Some(root) = software.key("Microsoft\\Windows Search\\VolumeInfoCache") else {
        return HashMap::new();
    };
    software
        .subkeys(&root)
        .iter()
        .filter_map(|k| {
            let label = software.value(k, "VolumeLabel")?.display();
            (!label.trim().is_empty()).then(|| (k.name.to_ascii_uppercase(), label))
        })
        .collect()
}

pub(super) fn from_hive(
    hive: &Hive,
    labels: &HashMap<String, String>,
    portable: &HashMap<String, String>,
) -> Mounted {
    let Some(key) = hive.key("MountedDevices") else {
        return Mounted::default();
    };
    let mut letters: HashMap<Vec<u8>, String> = HashMap::new();
    let mut volumes: Vec<(String, Vec<u8>)> = Vec::new();
    for v in hive.values(&key) {
        let lower = v.name.to_ascii_lowercase();
        if let Some(letter) = lower.strip_prefix("\\dosdevices\\") {
            letters
                .entry(v.data.clone())
                .or_insert_with(|| letter.to_ascii_uppercase());
        } else if let Some(guid) = lower.strip_prefix("\\??\\volume") {
            volumes.push((guid.to_string(), v.data.clone()));
        }
    }
    let mut volumes: HashMap<String, Volume> = volumes
        .into_iter()
        .map(|(guid, data)| {
            let letter = letters.get(&data).cloned();
            let label = letter.as_ref().and_then(|l| labels.get(l)).cloned();
            (
                guid,
                Volume {
                    letter,
                    description: describe(&data),
                    label,
                },
            )
        })
        .collect();
    // A basic GPT volume's GUID is its partition's: a letter whose
    // identification is that partition names the volume even when no
    // `\??\Volume{GUID}` value is left (3 of the 5 volumes of a real
    // Windows 10 user's `MountPoints2`).
    for (data, letter) in &letters {
        if data.len() == 24 && data.starts_with(b"DMIO:ID:") {
            volumes.entry(guid(&data[8..24])).or_insert_with(|| Volume {
                letter: Some(letter.clone()),
                description: describe(data),
                label: labels.get(letter).cloned(),
            });
        }
    }
    // A removable drive Windows Portable Devices named: its letter or its
    // label completes what `MountedDevices` said, or is all there is.
    for (guid, name) in portable {
        let (letter, label) = match name.strip_suffix(":\\") {
            Some(l) if l.len() == 1 => (Some(format!("{}:", l.to_ascii_uppercase())), None),
            _ => (None, Some(name.clone())),
        };
        let v = volumes.entry(guid.clone()).or_insert_with(|| Volume {
            letter: None,
            description: "volume seen by Windows Portable Devices".into(),
            label: None,
        });
        v.letter = v.letter.take().or(letter);
        v.label = v.label.take().or(label);
    }
    Mounted { volumes }
}

fn utf16(b: &[u8]) -> Option<String> {
    if b.len() < 4 || !b.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let text = String::from_utf16(&units).ok()?;
    let text = text.trim_end_matches('\0').to_string();
    (!text.is_empty() && text.chars().all(|c| !c.is_control())).then_some(text)
}

/// A GUID in Windows' layout (the first three fields little-endian).
fn guid(b: &[u8]) -> String {
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// What a `MountedDevices` value identifies.
pub(super) fn describe(data: &[u8]) -> String {
    if data.len() == 24 && data.starts_with(b"DMIO:ID:") {
        return format!("GPT partition {}", guid(&data[8..24]));
    }
    if data.len() == 12 {
        let signature = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let offset = u64::from_le_bytes([
            data[4], data[5], data[6], data[7], data[8], data[9], data[10], data[11],
        ]);
        let at = if offset.is_multiple_of(1 << 20) {
            format!("{} MiB", offset >> 20)
        } else {
            format!("{offset} bytes")
        };
        return format!("MBR partition (disk signature {signature:#010x}, offset {at})");
    }
    // Some identifications are plain ASCII (VeraCrypt writes its name).
    if data.starts_with(b"VeraCrypt") {
        return "VeraCrypt volume".into();
    }
    match utf16(data) {
        Some(t) => device(&t).unwrap_or(t),
        None => format!(
            "unknown ({} bytes: {})",
            data.len(),
            data.iter()
                .take(12)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
    }
}

/// A PnP device path (`\??\SCSI#CdRom&Ven_NEC&Prod_Drive#serial#{class}`) in words.
fn device(path: &str) -> Option<String> {
    let path = path
        .strip_prefix("\\??\\")
        .or_else(|| path.strip_prefix("_??_"))
        .unwrap_or(path);
    let mut parts = path.split('#');
    let bus = parts.next()?;
    let ids = parts.next()?;
    let serial = parts.next();
    let mut fields = ids.split('&');
    let class = fields.next()?;
    let mut vendor = None;
    let mut product = None;
    for f in fields {
        if let Some(v) = f.strip_prefix("Ven_") {
            vendor = Some(v.replace('_', " "));
        } else if let Some(p) = f.strip_prefix("Prod_") {
            product = Some(p.replace('_', " "));
        }
    }
    if vendor.is_none() && product.is_none() {
        return None;
    }
    let kind = match class {
        "CdRom" => "CD/DVD drive",
        "Disk" => "disk",
        other => other,
    };
    let bus = if bus.eq_ignore_ascii_case("USBSTOR") {
        "USB "
    } else {
        ""
    };
    let name = [vendor, product]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    // The serial ends in `&0` (the interface); a generated one has `&` inside.
    let serial = serial
        .map(|s| s.trim_end_matches("&0"))
        .filter(|s| !s.is_empty() && !s.contains('&'));
    Some(match serial {
        Some(s) => format!("{bus}{kind} {name} (serial {s})"),
        None => format!("{bus}{kind} {name}"),
    })
}
