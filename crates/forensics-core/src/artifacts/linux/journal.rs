//! systemd's journal (`/var/log/journal/<machine id>/system.journal`,
//! `user-<uid>.journal`, and the `~`-suffixed files it sets aside when it finds
//! one not closed properly). Distributions that log through journald alone
//! (Fedora, Arch, Ubuntu with persistent storage) have nothing else; those with
//! rsyslog keep both.
//!
//! The format is systemd's own, written in its documentation ("Journal File
//! Format"): a header, then objects one after the other (`DATA` objects hold one
//! `FIELD=value` each, deduplicated; an `ENTRY` lists the data objects of one
//! message with its time). The file is read **object by object from the start**
//! rather than through the hash tables and entry arrays: the arrays of a file
//! left open by a crash may not have been written, the objects have.
//!
//! Only the entries the examiner's artefacts want are returned (who logged in,
//! what `sudo` ran, which USB devices and volumes appeared): a journal holds
//! every message of the system, millions of lines a year.

use std::collections::HashMap;
use std::io::Read;

use super::{usb_events, UsbLine};
use crate::artifacts::{put, row};
use crate::case::windows_artifacts::NewArtifact;

const SIGNATURE: &[u8; 8] = b"LPKSHHRH";
/// Incompatible flags: compact (32-bit) offsets.
const COMPRESSED_ZSTD: u8 = 4;
const COMPACT: u32 = 16;
/// Object flags (the object's own compression).
const OBJ_XZ: u8 = 1;
const OBJ_LZ4: u8 = 2;
const OBJECT_DATA: u8 = 1;
const OBJECT_ENTRY: u8 = 3;
/// What one decompressed value may weigh, one decoded value ever kept, the
/// objects walked: far beyond a real journal.
const MAX_VALUE: usize = 8 << 20;
const MAX_CACHE: usize = 1 << 20;
/// What the cache of decoded fields may hold in all (a message is up to
/// `MAX_VALUE`; a journal has many distinct ones).
const MAX_CACHE_BYTES: usize = 256 << 20;
/// The fields a row is made of: the others are not kept once decoded.
const WANTED_FIELDS: [&str; 7] = [
    "MESSAGE",
    "SYSLOG_IDENTIFIER",
    "_COMM",
    "_TRANSPORT",
    "_SYSTEMD_UNIT",
    "_UID",
    "_HOSTNAME",
];
const MAX_OBJECTS: u64 = 200_000_000;

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// A DATA object's `FIELD=value`, decompressed.
fn data_of(file: &[u8], at: u64, compact: bool) -> Option<(String, String)> {
    let at = usize::try_from(at).ok()?;
    let kind = *file.get(at)?;
    let flags = *file.get(at + 1)?;
    let size = usize::try_from(le64(file, at + 8)?).ok()?;
    if kind != OBJECT_DATA {
        return None;
    }
    let start = at.checked_add(if compact { 72 } else { 64 })?;
    let end = at.checked_add(size)?;
    let stored = file.get(start..end)?;
    let bytes: Vec<u8> = if flags & OBJ_XZ != 0 {
        let mut out = Vec::new();
        lzma_rust2::XzReader::new_mem_limit(stored, true, 64 << 20)
            .take(MAX_VALUE as u64)
            .read_to_end(&mut out)
            .ok()?;
        out
    } else if flags & OBJ_LZ4 != 0 {
        // The uncompressed size (u64), then an LZ4 block.
        let n = usize::try_from(le64(stored, 0)?).ok()?;
        if n > MAX_VALUE {
            return None;
        }
        lz4_flex::block::decompress(stored.get(8..)?, n).ok()?
    } else if flags & COMPRESSED_ZSTD != 0 {
        let mut out = Vec::new();
        ruzstd::decoding::StreamingDecoder::new(stored)
            .ok()?
            .take(MAX_VALUE as u64)
            .read_to_end(&mut out)
            .ok()?;
        out
    } else {
        // The name is in the clear: a field no row is made of is not even copied
        // (a compressed one is known once inflated; the caller drops it).
        let eq = stored.iter().position(|&b| b == b'=')?;
        if !WANTED_FIELDS.contains(&std::str::from_utf8(&stored[..eq]).ok()?) {
            return None;
        }
        stored.to_vec()
    };
    // A text field is `NAME=value`; a binary one (`NAME\n` + length) is not
    // a message anyone reads here.
    let eq = bytes.iter().position(|&b| b == b'=')?;
    let name = std::str::from_utf8(&bytes[..eq]).ok()?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some((
        name.to_string(),
        String::from_utf8_lossy(&bytes[eq + 1..]).into_owned(),
    ))
}

/// One message of the journal.
pub(super) struct Message {
    /// Microseconds since 1970, UTC.
    pub realtime: u64,
    pub program: String,
    pub text: String,
    pub transport: String,
    pub host: Option<String>,
}

/// Every message of a journal file the `keep` function wants.
pub(super) fn messages(file: &[u8], keep: &dyn Fn(&Message) -> bool) -> Vec<Message> {
    if file.get(..8) != Some(SIGNATURE) {
        return Vec::new();
    }
    let incompatible = le32(file, 12).unwrap_or(0);
    let compact = incompatible & COMPACT != 0;
    let header_size = le64(file, 88).unwrap_or(0).clamp(208, 4096) as usize;
    let mut cache: HashMap<u64, Option<(String, String)>> = HashMap::new();
    let mut cached_bytes = 0usize;
    let mut out = Vec::new();
    let mut at = header_size.next_multiple_of(8);
    let mut objects = 0u64;
    while at + 16 <= file.len() && objects < MAX_OBJECTS {
        objects += 1;
        let kind = file[at];
        let size = le64(file, at + 8).unwrap_or(0) as usize;
        // An object that does not fit, or has no size: the file ends here
        // (a tail not yet written, or damaged).
        if size < 16 || at.checked_add(size).is_none_or(|e| e > file.len()) || kind > 7 {
            break;
        }
        if kind == OBJECT_ENTRY && size >= 64 {
            let realtime = le64(file, at + 24).unwrap_or(0);
            let item = if compact { 4 } else { 16 };
            let mut fields: HashMap<String, String> = HashMap::new();
            let mut p = at + 64;
            while p + item <= at + size {
                let offset = if compact {
                    u64::from(le32(file, p).unwrap_or(0))
                } else {
                    le64(file, p).unwrap_or(0)
                };
                p += item;
                if offset == 0 {
                    continue;
                }
                let decoded = match cache.get(&offset) {
                    Some(d) => d.clone(),
                    None => {
                        let d = data_of(file, offset, compact)
                            .filter(|(k, _)| WANTED_FIELDS.contains(&k.as_str()));
                        let size = d.as_ref().map_or(0, |(k, v)| k.len() + v.len());
                        if cache.len() < MAX_CACHE && cached_bytes + size <= MAX_CACHE_BYTES {
                            cached_bytes += size;
                            cache.insert(offset, d.clone());
                        }
                        d
                    }
                };
                if let Some((k, v)) = decoded {
                    fields.entry(k).or_insert(v);
                }
            }
            let program = fields
                .remove("SYSLOG_IDENTIFIER")
                .or_else(|| fields.remove("_COMM"))
                .unwrap_or_default();
            let m = Message {
                realtime,
                program,
                text: fields.remove("MESSAGE").unwrap_or_default(),
                transport: fields.remove("_TRANSPORT").unwrap_or_default(),
                host: fields.remove("_HOSTNAME"),
            };
            if keep(&m) {
                out.push(m);
            }
        }
        at = (at + size).next_multiple_of(8);
    }
    out
}

/// UTC text of microseconds since 1970.
fn utc(us: u64) -> Option<String> {
    let secs = i64::try_from(us / 1_000_000).ok()?;
    crate::util::unix_seconds_text(secs)
}

/// The authentication and USB rows of a journal file.
pub(super) fn read(file: &[u8], file_name: &str) -> Vec<NewArtifact> {
    let wanted = |m: &Message| {
        super::auth_event(&m.program, &m.text).is_some()
            || (m.transport == "kernel" && m.text.starts_with("usb "))
            || m.program == "udisksd"
                && (m.text.starts_with("Mounted ") || m.text.starts_with("Unmounted "))
    };
    let all = messages(file, &wanted);
    let mut rows = Vec::new();
    for m in &all {
        let Some((event, user, address)) = super::auth_event(&m.program, &m.text) else {
            continue;
        };
        let when = utc(m.realtime);
        let mut a = row("linux.auth");
        a.occurred = when.clone();
        a.title = Some(format!("{}: {}", m.program, event));
        put(&mut a, "time", when);
        put(&mut a, "service", Some(m.program.clone()));
        put(&mut a, "event", Some(event.to_string()));
        put(&mut a, "username", user);
        put(&mut a, "source_address", address);
        put(&mut a, "details", Some(m.text.clone()));
        put(&mut a, "host", m.host.clone());
        put(&mut a, "log", Some(file_name.to_string()));
        rows.push(a);
    }
    let lines: Vec<UsbLine> = all
        .iter()
        .filter(|m| m.transport == "kernel" || m.program == "udisksd")
        .map(|m| UsbLine {
            utc: utc(m.realtime),
            local: None,
            message: m.text.clone(),
            mount: m.program == "udisksd",
        })
        .collect();
    for mut a in usb_events(lines) {
        put(&mut a, "log", Some(file_name.to_string()));
        rows.push(a);
    }
    rows
}
