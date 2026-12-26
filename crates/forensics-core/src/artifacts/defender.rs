//! Microsoft Defender's service log (`ProgramData\Microsoft\Windows Defender\
//! Support\MPLog-<date>-<time>.log`, UTF-16): a text of the antivirus' own
//! notes, mostly noise. Two things in it matter to an investigation:
//!
//! - the **behaviour-monitoring blocks** (`BEGIN BM telemetry` ... `END BM
//!   telemetry`): the process the engine flagged (`ImagePath`, its SHA-256,
//!   `ProcessID`, the process' creation time as a FILETIME, the signature that
//!   fired -- `TelemetryName`, e.g. `Behavior:Win32/VbsDrop.A` -- or the taint
//!   information for a process judged friendly), when it did;
//! - the lines `Setting original file name "<name>" for "<path>"`: a file
//!   (often an executable or a library) the engine opened, with the time.
//!
//! Line stamps are UTC (`...Z`); a block's `CreationTime` is the machine's local
//! time (`MM-DD-YYYY hh:mm:ss`), kept as such. The block has no stamp of its
//! own: the nearest line above it dates it, to the second.
//!
//! Untrusted bytes: the file is read up to a limit, every parse is checked.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;

/// Bytes of the log read at most (Defender rotates it near 32 MiB).
const MAX_BYTES: u64 = 128 << 20;
/// Rows handed on at a time.
const ROWS_PER_PART: usize = 10_000;
/// Rows of one log at most.
const MAX_ROWS: usize = 2_000_000;

/// Whether `lower` (a lower-case path) is a service log.
pub fn is_log(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or("");
    name.starts_with("mplog-") && name.ends_with(".log") && lower.contains("/windows defender/")
}

/// Whether `lower` (a lower-case path) is a quarantine entry
/// (`Quarantine\Entries\{GUID}`, `crypto::defender`).
pub fn is_quarantine_entry(lower: &str) -> bool {
    lower.contains("/windows defender/quarantine/entries/{")
}

/// The rows of a quarantine entry: one per thing the detection quarantined,
/// with whether the quarantined file is still in `ResourceData` (it can be
/// read there, decrypted, as an embedded element).
pub fn quarantine(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(1 << 20))
        .map_err(|e| e.to_string())?;
    let Some(entry) = crate::crypto::defender::entry(&bytes) else {
        return Err("not a Defender quarantine entry".into());
    };
    // The quarantine folder, as the volume spells it.
    let root = input
        .path
        .to_ascii_lowercase()
        .rfind("/entries/")
        .map(|i| &input.path[..i]);
    let mut resources: Vec<Option<&crate::crypto::defender::Resource>> =
        entry.resources.iter().map(Some).collect();
    if resources.is_empty() {
        resources.push(None);
    }
    let mut rows = Vec::new();
    for (i, r) in resources.into_iter().enumerate() {
        let mut a = NewArtifact {
            kind: "defender_quarantine".into(),
            ..Default::default()
        };
        a.occurred = entry.detected.clone();
        a.origin_locator = Some(format!("resource {i}"));
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                a.data.insert(k.into(), v.into());
            }
        };
        put("quarantined", entry.detected.clone());
        put("threat_name", Some(entry.threat_name.clone()));
        if let Some(r) = r {
            let shown = r.path.strip_prefix(r"\\?\").unwrap_or(&r.path).to_string();
            put("resource_type", Some(r.kind.clone()));
            put("original_path", Some(shown.clone()));
            put("file_created", r.created.clone());
            put("file_modified", r.modified.clone());
            put("file_accessed", r.accessed.clone());
            put("attributes", r.attributes.map(|v| format!("0x{v:X}")));
            put("sha1", r.sha1.clone());
            let kept = r.sha1.as_deref().and_then(|h| {
                let path = format!("{}/ResourceData/{}/{h}", root?, h.get(..2)?);
                (input.sibling)(&path).map(|_| path)
            });
            put("quarantined_file", kept);
            if let Some(n) = r.size {
                a.data.insert("file_size".into(), n.into());
            }
            a.title = Some(shown);
        }
        a.data.insert("threat_id".into(), entry.threat_id.into());
        rows.push(a);
    }
    Ok(rows)
}

/// Whether `lower` (a lower-case path) is a detection of Defender's history
/// (`Scans\History\Service\DetectionHistory\<n>\<GUID>`).
pub fn is_detection(lower: &str) -> bool {
    lower.contains("/windows defender/scans/history/service/detectionhistory/")
        && lower
            .rsplit('/')
            .next()
            .is_some_and(|n| n.len() == 36 && n.matches('-').count() == 4)
}

/// One value of a detection file: a length, a type, the value (aligned to 8).
enum Value<'a> {
    Int(u64),
    Text(String),
    Time(u64),
    Guid(&'a [u8]),
    Bag(&'a [u8]),
    Other,
}

/// The values of a detection file, in order.
fn values(b: &[u8]) -> Vec<Value<'_>> {
    let le32 = |at: usize| {
        b.get(at..at + 4)
            .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
    };
    let mut out = Vec::new();
    let mut at = 0usize;
    while let (Some(len), Some(kind)) = (le32(at), le32(at + 4)) {
        let len = len as usize;
        let Some(v) = b.get(at + 8..(at + 8).saturating_add(len)) else {
            break;
        };
        out.push(match (kind, len) {
            (0x15, _) => {
                let units: Vec<u16> = v
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&u| u != 0)
                    .collect();
                Value::Text(String::from_utf16_lossy(&units))
            }
            (0x0A, 8) => Value::Time(u64::from_le_bytes(v.try_into().unwrap())),
            (0x1E, 16) => Value::Guid(v),
            (0x28, _) => Value::Bag(v),
            (_, 4) => Value::Int(u32::from_le_bytes(v.try_into().unwrap()) as u64),
            (_, 8) => Value::Int(u64::from_le_bytes(v.try_into().unwrap())),
            _ => Value::Other,
        });
        at = (at + 8 + len).div_ceil(8) * 8;
        if out.len() >= 4096 {
            break;
        }
    }
    out
}

/// A GUID as Windows writes it (`{XXXXXXXX-...}`), from its 16 bytes.
fn guid(v: &[u8]) -> String {
    let d1 = u32::from_le_bytes(v[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(v[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(v[6..8].try_into().unwrap());
    let rest: String = v[8..16].iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{{{d1:08X}-{d2:04X}-{d3:04X}-{}-{}}}",
        &rest[..4],
        &rest[4..]
    )
}

/// The `ThreatTracking*` property bag: names and values (strings, numbers).
fn bag(v: &[u8]) -> Vec<(String, String)> {
    let le32 = |at: usize| {
        v.get(at..at + 4)
            .map(|x| u32::from_le_bytes(x.try_into().unwrap()))
    };
    let utf16 = |s: &[u8]| {
        let units: Vec<u16> = s
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        String::from_utf16_lossy(&units)
    };
    let mut out = Vec::new();
    let mut at = 0x18usize;
    while out.len() < 256 {
        let Some(name_len) = le32(at) else { break };
        let Some(name) = v.get(at + 4..(at + 4).saturating_add(name_len as usize)) else {
            break;
        };
        at += 4 + name_len as usize;
        let Some(kind) = le32(at) else { break };
        at += 4;
        let value = match kind {
            3 => {
                let x = le32(at).map(|x| x.to_string());
                at += 4;
                x
            }
            4 => {
                let x = v
                    .get(at..at + 8)
                    .map(|x| u64::from_le_bytes(x.try_into().unwrap()).to_string());
                at += 8;
                x
            }
            5 => {
                let x = v.get(at).map(|b| (*b != 0).to_string());
                at += 1;
                x
            }
            6 => {
                let Some(len) = le32(at) else { break };
                let x = v
                    .get(at + 4..(at + 4).saturating_add(len as usize))
                    .map(utf16);
                at += 4 + len as usize;
                x
            }
            _ => break,
        };
        match value {
            Some(value) => out.push((utf16(name), value)),
            None => break,
        }
    }
    out
}

/// Defender's names of a detection's state (`ThreatStatusID`).
fn status(id: u64) -> String {
    match id {
        0 => "unknown".into(),
        1 => "detected".into(),
        2 => "cleaned".into(),
        3 => "quarantined".into(),
        4 => "removed".into(),
        5 => "allowed".into(),
        6 => "blocked".into(),
        102 => "quarantine failed".into(),
        103 => "remove failed".into(),
        104 => "allow failed".into(),
        105 => "abandoned".into(),
        107 => "block failed".into(),
        n => n.to_string(),
    }
}

/// A detection of Defender's history: one row per thing it named (a file, a
/// registry key...). Checked against `Get-MpThreatDetection` on files Defender
/// detected in a test machine: the values come in order -- the threat's id, the
/// detection's GUID, `Magic.Version`, the threat's name, numbers (the 6th the
/// threat's state), then for each resource `Magic.Version`, its type and its
/// path, then the `ThreatTracking*` bag (hashes, size), then the last status
/// change, the quarantine entry's GUID, the user, the process, the initial
/// detection and the remediation.
pub fn detection(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(1 << 20))
        .map_err(|e| e.to_string())?;
    let v = values(&bytes);
    let (Some(Value::Int(threat_id)), Some(Value::Guid(id)), Some(Value::Text(magic))) =
        (v.first(), v.get(1), v.get(2))
    else {
        return Err("not a Defender detection".into());
    };
    if !magic.starts_with("Magic.Version") {
        return Err("not a Defender detection".into());
    }
    let threat = match v.get(3) {
        Some(Value::Text(t)) => t.clone(),
        _ => String::new(),
    };
    let state = match v.get(9) {
        Some(Value::Int(n)) => Some(status(*n)),
        _ => None,
    };
    let bag_at = v.iter().position(|x| matches!(x, Value::Bag(_)));
    // Resources: after the second `Magic.Version`, (type, path) pairs up to the bag.
    let mut resources = Vec::new();
    let mut k = 4;
    let end = bag_at.unwrap_or(v.len());
    while k < end {
        if let (Some(Value::Text(m)), Some(Value::Text(kind)), Some(Value::Text(path))) =
            (v.get(k), v.get(k + 1), v.get(k + 2))
        {
            if m.starts_with("Magic.Version") {
                resources.push((kind.clone(), path.clone()));
                k += 3;
                continue;
            }
        }
        k += 1;
    }
    let tracking = match bag_at.and_then(|i| v.get(i)) {
        Some(Value::Bag(b)) => bag(b),
        _ => Vec::new(),
    };
    let tracked = |name: &str| {
        tracking
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    // After the bag: the user and the process (the first two texts), the
    // quarantine entry (the GUID), the initial detection (the second time),
    // the remediation (the third; the first, the same in what was checked).
    let after = bag_at.map_or(&v[..0], |i| &v[i + 1..]);
    let texts: Vec<&String> = after
        .iter()
        .filter_map(|x| match x {
            Value::Text(t) => Some(t),
            _ => None,
        })
        .collect();
    let times: Vec<u64> = after
        .iter()
        .filter_map(|x| match x {
            Value::Time(t) => Some(*t),
            _ => None,
        })
        .collect();
    let quarantine = after.iter().find_map(|x| match x {
        Value::Guid(g) => Some(guid(g)),
        _ => None,
    });
    let initial = times
        .get(1)
        .copied()
        .and_then(crate::filesystem::archive::filetime_utc);
    let remediation = times
        .get(2)
        .or(times.first())
        .copied()
        .and_then(crate::filesystem::archive::filetime_utc);
    if resources.is_empty() {
        resources.push((String::new(), String::new()));
    }
    let mut rows = Vec::new();
    for (i, (kind, path)) in resources.into_iter().enumerate() {
        let mut a = NewArtifact {
            kind: "defender_detections".into(),
            ..Default::default()
        };
        a.occurred = initial.clone();
        a.title = Some(if path.is_empty() {
            threat.clone()
        } else {
            path.clone()
        });
        a.origin_locator = Some(format!("resource {i}"));
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                a.data.insert(k.into(), v.into());
            }
        };
        put("initial_detection", initial.clone());
        put("threat_name", Some(threat.clone()));
        put("threat_status", state.clone());
        put("resource_type", Some(kind));
        put("original_path", Some(path));
        put("user", texts.first().map(|s| s.to_string()));
        put("process", texts.get(1).map(|s| s.to_string()));
        put("remediation_time", remediation.clone());
        put("sha256", tracked("ThreatTrackingSha256"));
        put("sha1", tracked("ThreatTrackingSha1"));
        put("md5", tracked("ThreatTrackingMD5"));
        put("detection_id", Some(guid(id)));
        put("quarantine_entry", quarantine.clone());
        if let Some(n) = tracked("ThreatTrackingSize").and_then(|s| s.parse::<u64>().ok()) {
            a.data.insert("file_size".into(), n.into());
        }
        a.data.insert("threat_id".into(), (*threat_id).into());
        rows.push(a);
    }
    Ok(rows)
}

/// `2023-11-14T22:13:20.546Z ...` -> (`2023-11-14 22:13:20`, the rest).
fn stamp(line: &str) -> Option<(String, &str)> {
    let (head, rest) = line.split_once(' ')?;
    // The first 19 bytes are ASCII, so slicing them never cuts a character.
    let date = head.get(..19).filter(|d| d.is_ascii())?;
    let b = date.as_bytes();
    if head.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return None;
    }
    if !b[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((format!("{} {}", &date[..10], &date[11..19]), rest))
}

/// `11-14-2023 23:13:20` -> `2023-11-14 23:13:20`.
fn us_date(s: &str) -> Option<String> {
    let (d, t) = s.trim().split_once(' ')?;
    let mut p = d.split('-');
    let (m, day, y) = (p.next()?, p.next()?, p.next()?);
    if y.len() != 4 || m.len() != 2 || day.len() != 2 || t.len() != 8 {
        return None;
    }
    Some(format!("{y}-{m}-{day} {t}"))
}

fn row(entry_type: &str) -> NewArtifact {
    let mut a = NewArtifact {
        kind: "defender_log".into(),
        ..Default::default()
    };
    a.data.insert("entry_type".into(), entry_type.into());
    a
}

/// The "behavior monitoring" row of one `BEGIN BM telemetry ... END` block,
/// dated by the stamped line that preceded it (`last_stamp`).
fn block_row(fields: &[(&str, &str)], last_stamp: &Option<String>, file: &str) -> NewArtifact {
    let get = |k: &str| {
        fields
            .iter()
            .find(|(key, _)| *key == k)
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
    };
    let mut a = row("behavior monitoring");
    a.occurred = last_stamp.clone();
    let threat = get("TelemetryName");
    a.title = threat.or(get("ImagePath")).map(String::from);
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            a.data.insert(k.into(), v.into());
        }
    };
    put("log_time", last_stamp.clone());
    put("threat_name", threat.map(String::from));
    put("file", get("ImagePath").map(String::from));
    put("image_hash", get("ImagePathHash").map(String::from));
    put("signature_id", get("SignatureID").map(String::from));
    put("threat_level", get("ThreatLevel").map(String::from));
    put("process_id", get("ProcessID").map(String::from));
    put(
        "process_started",
        get("ProcessCreationTime")
            .and_then(|v| v.parse::<u64>().ok())
            .and_then(crate::filesystem::archive::filetime_utc),
    );
    put("bm_time", get("CreationTime").and_then(us_date));
    put("taint_info", get("Taint Info").map(String::from));
    put("operations", get("Operations").map(String::from));
    put("log_file", Some(file.to_string()));
    a
}

pub fn read(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let text = super::powershell::decode(&bytes);
    drop(bytes);
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let mut rows: Vec<NewArtifact> = Vec::new();
    let mut total = 0usize;
    let mut last_stamp: Option<String> = None;
    let mut block: Option<Vec<(&str, &str)>> = None;
    for line in text.lines() {
        let line = line.trim_end();
        // A line inside an open block continues it, unless it is its `END`
        // (emit the block), or a stamped line / a new `BEGIN` -- which an `END`
        // should have preceded: the block was truncated, so it is abandoned and
        // the line read normally, instead of swallowing the rest of the file.
        if block.is_some() {
            if line.starts_with("END BM telemetry") {
                let fields = block.take().unwrap_or_default();
                rows.push(block_row(&fields, &last_stamp, &file));
            } else if !line.starts_with("BEGIN BM telemetry") && stamp(line).is_none() {
                if let (Some((k, v)), Some(fields)) = (line.split_once(':'), block.as_mut()) {
                    // Few lines: a block is short; a runaway one is dropped.
                    if fields.len() < 64 {
                        fields.push((k, v));
                    }
                }
            } else {
                block = None;
            }
        }
        if block.is_none() {
            if line.starts_with("BEGIN BM telemetry") {
                block = Some(Vec::new());
            } else if let Some((when, rest)) = stamp(line) {
                last_stamp = Some(when.clone());
                // Most lines come from the engine: `Engine:Setting original file name`.
                let rest = rest.strip_prefix("Engine:").unwrap_or(rest);
                if let Some(tail) = rest.strip_prefix("Setting original file name \"") {
                    // `<name>" for "<path>", hr=0x0`
                    if let Some((name, after)) = tail.split_once("\" for \"") {
                        let path = after.rsplit_once("\", hr=").map_or(after, |(p, _)| p);
                        let mut a = row("file seen");
                        a.occurred = Some(when.clone());
                        a.title = Some(path.to_string());
                        a.data.insert("log_time".into(), when.into());
                        a.data.insert("file".into(), path.into());
                        a.data.insert("original_name".into(), name.into());
                        a.data.insert("log_file".into(), file.clone().into());
                        rows.push(a);
                    }
                }
            }
        }
        if rows.len() >= ROWS_PER_PART {
            total += rows.len();
            part(std::mem::take(&mut rows));
            if !crate::job::room(total, MAX_ROWS, "rows") {
                break;
            }
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::datasource::memory::BytesSource;

    fn utf16(text: &str) -> Vec<u8> {
        std::iter::once(0xFEFFu16)
            .chain(text.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn rows(text: &str) -> (Vec<NewArtifact>, usize) {
        let none = |_: &str| None;
        let input = Input {
            path: "/ProgramData/Microsoft/Windows Defender/Support/MPLog-20231114-231500.log",
            source: Arc::new(BytesSource::new(utf16(text))),
            sibling: &none,
        };
        let mut parts = 0;
        let rest = read(&input, &mut |p| parts += p.len()).unwrap();
        (rest, parts)
    }

    const LOG: &str = "\r\n----\r\nAntivirus Microsoft Defender Service Log\r\n2023-11-14T22:13:20.153Z [Mini-filter] Unsuccessful scan status: x\r\n\r\nBEGIN BM telemetry\r\nGUID:{00000001}\r\nTelemetryName:Behavior:Win32/VbsDrop.A\r\nSignatureID:10000000000001\r\nProcessID:4000\r\nProcessCreationTime:133444736000000000\r\nCreationTime:11-14-2023 23:13:20\r\nImagePath:C:\\Users\\Zoe\\AppData\\Local\\Temp\\lu\\nada.exe\r\nImagePathHash:1234\r\nEND BM telemetry\r\n\r\n2023-11-14T22:54:14.801Z Setting original file name \"rundll32.exe\" for \"c:\\windows\\system32\\rundll32.exe\", hr=0x0\r\n";

    #[test]
    fn a_detection_block_and_a_file_seen() {
        assert!(is_log(
            "/programdata/microsoft/windows defender/support/mplog-1.log"
        ));
        let (r, _) = rows(LOG);
        assert_eq!(r.len(), 2);
        let bm = &r[0].data;
        assert_eq!(bm["entry_type"], "behavior monitoring");
        assert_eq!(bm["threat_name"], "Behavior:Win32/VbsDrop.A");
        assert_eq!(
            bm["file"],
            "C:\\Users\\Zoe\\AppData\\Local\\Temp\\lu\\nada.exe"
        );
        assert_eq!(bm["bm_time"], "2023-11-14 23:13:20");
        assert_eq!(bm["process_started"], "2023-11-14 22:13:20");
        // The block is dated by the line above it, in UTC.
        assert_eq!(r[0].occurred.as_deref(), Some("2023-11-14 22:13:20"));
        let f = &r[1].data;
        assert_eq!(f["original_name"], "rundll32.exe");
        assert_eq!(f["file"], "c:\\windows\\system32\\rundll32.exe");
        assert_eq!(r[1].occurred.as_deref(), Some("2023-11-14 22:54:14"));
    }

    #[test]
    fn an_unterminated_block_does_not_swallow_the_rest_of_the_log() {
        // A `BEGIN BM telemetry` with no `END`, then a stamped `file seen` line:
        // the broken block is abandoned so the later line is still read.
        let log = "BEGIN BM telemetry\r\nTelemetryName:Behavior:X\r\nImagePath:c:\\a.exe\r\n2023-11-14T22:54:14.801Z Setting original file name \"a.exe\" for \"c:\\a.exe\", hr=0x0\r\n";
        let (r, _) = rows(log);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data["entry_type"], "file seen");
        assert_eq!(r[0].data["original_name"], "a.exe");
    }

    #[test]
    fn a_stamp_with_a_multibyte_char_in_the_date_never_panics() {
        // 'é' lands inside the first 19 bytes: the ASCII-only check rejects it
        // instead of slicing a non-char boundary.
        let (r, _) = rows("2023-11-14T22:56:5éZ ProductId: 2\r\n");
        assert!(r.is_empty());
    }

    #[test]
    fn damage_never_panics_and_rows_are_handed_on_in_parts() {
        let _ = rows("BEGIN BM telemetry\r\nProcessCreationTime:99999999999999999999");
        let _ = rows("2023-11-14T22:5");
        let _ = rows("");
        let many: String = (0..10_001)
            .map(|i| format!("2023-11-14T22:54:14.801Z Setting original file name \"a\" for \"c:\\f{i}\", hr=0x0\r\n"))
            .collect();
        let (rest, parts) = rows(&many);
        assert_eq!((parts, rest.len()), (10_000, 1));
    }

    /// `FORENSICS_MPLOG`: a real `MPLog-*.log`.
    #[test]
    #[ignore]
    fn real_service_log() {
        let Ok(path) = std::env::var("FORENSICS_MPLOG") else {
            return;
        };
        let bytes = std::fs::read(&path).unwrap();
        let none = |_: &str| None;
        let input = Input {
            path: "/ProgramData/Microsoft/Windows Defender/Support/MPLog-1.log",
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &none,
        };
        let mut all = Vec::new();
        let rest = read(&input, &mut |p| all.extend(p)).unwrap();
        all.extend(rest);
        let bm: Vec<_> = all
            .iter()
            .filter(|r| r.data["entry_type"] == "behavior monitoring")
            .collect();
        eprintln!("{} rows, {} detections", all.len(), bm.len());
        for r in bm.iter().take(4) {
            eprintln!("{:?} {:?}", r.occurred, r.data);
        }
    }
}
