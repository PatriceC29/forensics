//! Microsoft Defender's quarantine (`ProgramData\Microsoft\Windows Defender\
//! Quarantine\`): every file RC4-encrypted with one key, the same on every
//! machine (Defender's engine carries it), each part encrypted from the key
//! stream's start -- no secret, nothing to ask.
//!
//! - `Entries\{GUID}`: one detection. A 0x3C-byte header (the two parts'
//!   lengths at 0x28 and 0x2C), the detection (the threat's id at 0, the
//!   time as a FILETIME at 0x20, the threat's name in UTF-8 at 0x34), then
//!   the resources: a count, their offsets, each a NUL-terminated UTF-16
//!   path, a 16-bit count of fields, a NUL-terminated type (`file`,
//!   `regkey`, `process`...), then the fields aligned to 4 bytes, each a
//!   16-bit size, a 16-bit id (its high byte the value's type), the value.
//!   The ids, checked on files Defender quarantined in a test machine with
//!   their dates set beforehand: `0x4002` the SHA-1 naming the file's
//!   `ResourceData`, `0x6012` the size, `0x600F` created, `0x6011`
//!   modified, `0x6010` last accessed (Defender's own read), `0x300A` the
//!   attributes, `0x200C` the path without its `\\?\` prefix.
//! - `ResourceData\<xx>\<SHA-1>`: the file itself, after a header: the
//!   security descriptor's length (`sd`) at 0x8, the descriptor from 0x14,
//!   the file's length (64 bits) at `sd + 0x1C`, the file from `sd + 0x28`.
//!   Two detections of the same content share it.
//!
//! Format: ERNW's "quarantine-formats" (CC BY-SA 4.0) and the
//! `defender-dump` script, described, not copied; the key is Defender's.
//! Untrusted bytes: every length is checked against what was read.

use super::rc4::Rc4;
use crate::filesystem::archive::filetime_utc;

/// Defender's quarantine key.
const KEY: [u8; 256] = [
    0x1E, 0x87, 0x78, 0x1B, 0x8D, 0xBA, 0xA8, 0x44, 0xCE, 0x69, 0x70, 0x2C, 0x0C, 0x78, 0xB7, 0x86,
    0xA3, 0xF6, 0x23, 0xB7, 0x38, 0xF5, 0xED, 0xF9, 0xAF, 0x83, 0x53, 0x0F, 0xB3, 0xFC, 0x54, 0xFA,
    0xA2, 0x1E, 0xB9, 0xCF, 0x13, 0x31, 0xFD, 0x0F, 0x0D, 0xA9, 0x54, 0xF6, 0x87, 0xCB, 0x9E, 0x18,
    0x27, 0x96, 0x97, 0x90, 0x0E, 0x53, 0xFB, 0x31, 0x7C, 0x9C, 0xBC, 0xE4, 0x8E, 0x23, 0xD0, 0x53,
    0x71, 0xEC, 0xC1, 0x59, 0x51, 0xB8, 0xF3, 0x64, 0x9D, 0x7C, 0xA3, 0x3E, 0xD6, 0x8D, 0xC9, 0x04,
    0x7E, 0x82, 0xC9, 0xBA, 0xAD, 0x97, 0x99, 0xD0, 0xD4, 0x58, 0xCB, 0x84, 0x7C, 0xA9, 0xFF, 0xBE,
    0x3C, 0x8A, 0x77, 0x52, 0x33, 0x55, 0x7D, 0xDE, 0x13, 0xA8, 0xB1, 0x40, 0x87, 0xCC, 0x1B, 0xC8,
    0xF1, 0x0F, 0x6E, 0xCD, 0xD0, 0x83, 0xA9, 0x59, 0xCF, 0xF8, 0x4A, 0x9D, 0x1D, 0x50, 0x75, 0x5E,
    0x3E, 0x19, 0x18, 0x18, 0xAF, 0x23, 0xE2, 0x29, 0x35, 0x58, 0x76, 0x6D, 0x2C, 0x07, 0xE2, 0x57,
    0x12, 0xB2, 0xCA, 0x0B, 0x53, 0x5E, 0xD8, 0xF6, 0xC5, 0x6C, 0xE7, 0x3D, 0x24, 0xBD, 0xD0, 0x29,
    0x17, 0x71, 0x86, 0x1A, 0x54, 0xB4, 0xC2, 0x85, 0xA9, 0xA3, 0xDB, 0x7A, 0xCA, 0x6D, 0x22, 0x4A,
    0xEA, 0xCD, 0x62, 0x1D, 0xB9, 0xF2, 0xA2, 0x2E, 0xD1, 0xE9, 0xE1, 0x1D, 0x75, 0xBE, 0xD7, 0xDC,
    0x0E, 0xCB, 0x0A, 0x8E, 0x68, 0xA2, 0xFF, 0x12, 0x63, 0x40, 0x8D, 0xC8, 0x08, 0xDF, 0xFD, 0x16,
    0x4B, 0x11, 0x67, 0x74, 0xCD, 0x0B, 0x9B, 0x8D, 0x05, 0x41, 0x1E, 0xD6, 0x26, 0x2E, 0x42, 0x9B,
    0xA4, 0x95, 0x67, 0x6B, 0x83, 0x98, 0xDB, 0x2F, 0x35, 0xD3, 0xC1, 0xB9, 0xCE, 0xD5, 0x26, 0x36,
    0xF2, 0x76, 0x5E, 0x1A, 0x95, 0xCB, 0x7C, 0xA4, 0xC3, 0xDD, 0xAB, 0xDD, 0xBF, 0xF3, 0x82, 0x53,
];

/// The decrypted start of every quarantine file but `ResourceData`'s.
const ENTRY_MAGIC: [u8; 8] = [0xdb, 0xe8, 0xc5, 0x01, 0x01, 0x00, 0x01, 0x00];
/// The decrypted start of a `ResourceData` file.
const DATA_MAGIC: [u8; 8] = [3, 0, 0, 0, 2, 0, 0, 0];
/// An entry's header.
const HEADER: usize = 0x3C;
/// Resources of one detection at most.
const MAX_RESOURCES: usize = 4096;
/// A security descriptor larger than this is damage.
const MAX_DESCRIPTOR: usize = 1 << 16;

/// `bytes` decrypted from the key stream's start.
pub fn decrypt(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    Rc4::new(&KEY).apply(&mut out);
    out
}

/// The key stream from its start (a `ResourceData` file read as a stream).
pub(crate) fn stream() -> Rc4 {
    Rc4::new(&KEY)
}

/// One detection: its time, its threat, what was quarantined.
#[derive(Debug, Default)]
pub struct Entry {
    pub detected: Option<String>,
    pub threat_id: u64,
    pub threat_name: String,
    pub resources: Vec<Resource>,
}

/// One thing the detection quarantined (a file, a registry key, a process).
#[derive(Debug, Default)]
pub struct Resource {
    /// As Defender wrote it (`\\?\C:\...`).
    pub path: String,
    pub kind: String,
    /// The name of its `ResourceData` file.
    pub sha1: Option<String>,
    pub size: Option<u64>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub attributes: Option<u32>,
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}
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

/// The UTF-16LE string at `at`, up to its NUL, and where it ends (past the NUL).
fn utf16z(b: &[u8], at: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut i = at;
    loop {
        let u = le16(b, i)?;
        i += 2;
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Some((String::from_utf16_lossy(&units), i))
}

/// An `Entries\{GUID}` file read.
pub fn entry(bytes: &[u8]) -> Option<Entry> {
    let header = decrypt(bytes.get(..HEADER)?);
    if header[..8] != ENTRY_MAGIC {
        return None;
    }
    let (l1, l2) = (le32(&header, 0x28)? as usize, le32(&header, 0x2C)? as usize);
    let d1 = decrypt(bytes.get(HEADER..HEADER.checked_add(l1)?)?);
    let d2_at = HEADER + l1;
    let d2 = decrypt(bytes.get(d2_at..d2_at.checked_add(l2)?)?);
    let name = d1.get(0x34..).unwrap_or_default();
    let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())];
    let mut out = Entry {
        detected: le64(&d1, 0x20).and_then(filetime_utc),
        threat_id: le64(&d1, 0).unwrap_or(0),
        threat_name: String::from_utf8_lossy(name).into_owned(),
        resources: Vec::new(),
    };
    let count = (le32(&d2, 0)? as usize).min(MAX_RESOURCES);
    for k in 0..count {
        let Some(at) = le32(&d2, 4 + 4 * k) else {
            break;
        };
        if let Some(r) = resource(&d2, at as usize) {
            out.resources.push(r);
        }
    }
    Some(out)
}

/// The resource at `at` of an entry's second part.
fn resource(d2: &[u8], at: usize) -> Option<Resource> {
    let (path, mut i) = utf16z(d2, at)?;
    let fields = le16(d2, i)?;
    i += 2;
    let rest = d2.get(i..)?;
    let nul = rest.iter().position(|&c| c == 0)?;
    let kind = String::from_utf8_lossy(&rest[..nul]).into_owned();
    i += nul + 1;
    let mut r = Resource {
        path,
        kind,
        ..Default::default()
    };
    for _ in 0..fields {
        i = i.checked_add(3)? & !3;
        let (size, id) = (le16(d2, i)? as usize, le16(d2, i + 2)?);
        let value = d2.get(i + 4..(i + 4).checked_add(size)?)?;
        i += 4 + size;
        let u64_of = || le64(value, 0).filter(|_| size == 8);
        match id {
            0x4002 if size == 20 => {
                r.sha1 = Some(value.iter().map(|b| format!("{b:02X}")).collect());
            }
            0x6012 => r.size = u64_of(),
            0x600F => r.created = u64_of().and_then(filetime_utc),
            0x6011 => r.modified = u64_of().and_then(filetime_utc),
            0x6010 => r.accessed = u64_of().and_then(filetime_utc),
            0x300A if size == 4 => r.attributes = le32(value, 0),
            _ => {}
        }
    }
    Some(r)
}

/// Whether `name` and `head` (its first bytes, still encrypted) are a
/// `ResourceData` file: a SHA-1 in capitals, the header's known start.
pub fn is_resource_data(name: &str, head: &[u8]) -> bool {
    name.len() == 40
        && name
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c))
        && head.len() >= 8
        && decrypt(&head[..8]) == DATA_MAGIC
}

/// Where the quarantined file starts in a decrypted `ResourceData` header
/// (`head`, its first bytes) and its length: `None` when `head` is too
/// short or damaged.
pub fn content_span(head: &[u8]) -> Option<(u64, u64)> {
    if head.get(..8)? != DATA_MAGIC {
        return None;
    }
    let sd = le32(head, 8)? as usize;
    if sd > MAX_DESCRIPTOR {
        return None;
    }
    let len = le64(head, sd + 0x1C)?;
    Some(((0x28 + sd) as u64, len))
}

/// The bytes of a `ResourceData` header to read for [`content_span`].
pub fn header_len(first: &[u8]) -> Option<usize> {
    let sd = le32(&decrypt(first.get(..12)?), 8)? as usize;
    (sd <= MAX_DESCRIPTOR).then_some(0x28 + sd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(path: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/testdata/defender/Quarantine/{path}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// Two detections Defender made of the antivirus test file in a test
    /// machine, the second with its dates set before (2001, 2002, 2003).
    #[test]
    fn real_entries_read() {
        let e = entry(&sample("Entries/{80008A1B-0000-0000-9708-DD110FC42DFA}")).unwrap();
        assert_eq!(e.threat_name, "Virus:DOS/EICAR_Test_File");
        assert_eq!(e.threat_id, 2_147_519_003);
        assert!(e
            .detected
            .as_deref()
            .unwrap()
            .starts_with("2026-12-09 22:35:31"));
        let [r] = &e.resources[..] else {
            panic!("{:?}", e.resources)
        };
        assert_eq!(r.path, r"\\?\C:\Users\Public\qtest\dates_test.txt");
        assert_eq!(r.kind, "file");
        assert_eq!(
            r.sha1.as_deref(),
            Some("F9460C6D2F39281734F9637BE7DDA96EA9AACD56")
        );
        assert_eq!(r.size, Some(68));
        assert_eq!(r.created.as_deref(), Some("2001-01-01 01:01:01"));
        assert_eq!(r.modified.as_deref(), Some("2002-02-02 02:02:02"));
        assert_eq!(r.attributes, Some(0x20));
    }

    /// The quarantined file, whole: the test file's well-known SHA-1.
    #[test]
    fn the_quarantined_file_comes_back() {
        use sha1::Digest;
        let name = "F9460C6D2F39281734F9637BE7DDA96EA9AACD56";
        let raw = sample(&format!("ResourceData/F9/{name}"));
        assert!(is_resource_data(name, &raw));
        assert!(!is_resource_data(
            name,
            &sample("Resources/F9/F9460C6D2F39281734F9637BE7DDA96EA9AACD56")
        ));
        let plain = decrypt(&raw);
        let head = &plain[..header_len(&raw).unwrap()];
        let (at, len) = content_span(head).unwrap();
        let file = &plain[at as usize..(at + len) as usize];
        assert_eq!(
            format!("{:x}", sha1::Sha1::digest(file)),
            "3395856ce81f2b7382dee72602f798b642f14140"
        );
    }

    #[test]
    fn damaged_files_never_panic() {
        let e = sample("Entries/{80008A1B-0000-0000-9708-DD110FC42DFA}");
        let d = sample("ResourceData/F9/F9460C6D2F39281734F9637BE7DDA96EA9AACD56");
        for cut in 0..e.len() {
            let _ = entry(&e[..cut]);
        }
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..2000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let mut m = e.clone();
            let at = rng as usize % m.len();
            m[at] ^= (rng >> 32) as u8 | 1;
            let _ = entry(&m);
            let mut m = d.clone();
            let at = rng as usize % m.len();
            m[at] ^= (rng >> 32) as u8 | 1;
            let _ = header_len(&m);
            let _ = content_span(&decrypt(&m));
        }
    }
}
