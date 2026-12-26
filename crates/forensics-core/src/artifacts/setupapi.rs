//! The device installation log (`Windows\INF\setupapi.dev.log` and the
//! `setupapi.dev.<date>.log` it is rotated into): Windows 7 and later write a
//! section for each device the plug-and-play manager installs --
//!
//! ```text
//! >>>  [Device Install (Hardware initiated) - USB\VID_0781&PID_5567\0123456789ABCDEF]
//! >>>  Section start 2026/01/02 03:04:05.100
//!      ...
//! <<<  Section end 2026/01/02 03:04:05.900
//! <<<  [Exit status: SUCCESS]
//! ```
//!
//! -- so the **first time a USB device was plugged into the machine**, with
//! its vendor, product and serial number. Times are the machine's local
//! time. Other sections (driver packages, restarts, removals) are not
//! device connections and are not listed.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;

/// A log is a few MiB; this much is read of it at most.
const MAX_BYTES: u64 = 64 << 20;
/// Sections given at most (a log of ten years has a few thousand).
const MAX_ROWS: usize = 100_000;

/// `2023/11/14 22:13:20.506` as `2023-11-14 22:13:20`.
fn time(s: &str) -> Option<String> {
    let s = s.trim();
    let (date, clock) = s.split_once(' ')?;
    let date = date.replace('/', "-");
    let clock = clock.split('.').next()?;
    (date.len() == 10 && clock.len() == 8).then(|| format!("{date} {clock}"))
}

/// The serial number of a device instance: the last part of
/// `USB\VID_..&PID_..\<serial>`, or of a `USBSTOR#Disk&Ven_..#<serial>&0#{..}`
/// -- not a number the system made up (`4&1a2b3c4&0&0`, which has `&` inside).
fn serial(id: &str) -> Option<String> {
    let last = if id.contains('#') {
        id.split('#').nth(2)?
    } else {
        id.rsplit('\\').next()?
    };
    let last = last.strip_suffix("&0").unwrap_or(last);
    (!last.is_empty() && !last.contains('&') && !last.contains('{') && last != id)
        .then(|| last.to_string())
}

struct Section {
    title: String,
    start: Option<String>,
    end: Option<String>,
    status: Option<String>,
    driver: Option<String>,
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let text = super::powershell::decode(&bytes);
    let file = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let mut rows = Vec::new();
    let mut open: Option<Section> = None;
    for line in text.lines() {
        if let Some(title) = line.strip_prefix(">>>  [") {
            // A new section: the one before (if it never ended) is dropped.
            open = title.strip_suffix(']').map(|t| Section {
                title: t.to_string(),
                start: None,
                end: None,
                status: None,
                driver: None,
            });
        } else if let Some(s) = open.as_mut() {
            if let Some(t) = line.strip_prefix(">>>  Section start ") {
                s.start = time(t);
            } else if let Some(t) = line.strip_prefix("<<<  Section end ") {
                s.end = time(t);
            } else if let Some(t) = line.strip_prefix("<<<  [Exit status: ") {
                s.status = t.strip_suffix(']').map(String::from);
                if let Some(done) = open.take() {
                    rows.extend(row(done, file));
                    if rows.len() >= MAX_ROWS {
                        break;
                    }
                }
            } else if s.driver.is_none() {
                if let Some((_, inf)) = line.split_once("Driver INF     - ") {
                    s.driver = inf.split(" (").next().map(String::from);
                }
            }
        }
    }
    Ok(rows)
}

/// The row of a finished section, if it is a device installation.
fn row(s: Section, file: &str) -> Option<NewArtifact> {
    let rest = s.title.strip_prefix("Device Install (")?;
    let (kind, device) = rest.split_once(") - ")?;
    let mut row = NewArtifact {
        kind: "device_installs".into(),
        occurred: s.start.clone(),
        title: Some(device.to_string()),
        ..Default::default()
    };
    let d = &mut row.data;
    d.insert("device".into(), device.into());
    d.insert("install_type".into(), kind.into());
    // The bus: `USB`, `SWD`, `PCI`, `USBSTOR`...
    if let Some(bus) = device.split(['\\', '#']).next() {
        d.insert("bus".into(), bus.into());
    }
    if let Some(serial) = serial(device) {
        d.insert("serial".into(), serial.into());
    }
    for (key, value) in [
        ("started", s.start),
        ("ended", s.end),
        ("status", s.status),
        ("driver", s.driver),
    ] {
        if let Some(v) = value {
            d.insert(key.into(), v.into());
        }
    }
    d.insert("log".into(), file.into());
    Some(row)
}
