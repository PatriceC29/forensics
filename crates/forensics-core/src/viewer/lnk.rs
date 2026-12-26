//! Windows shortcuts (`.lnk`, MS-SHLLINK): what a shortcut records about its
//! target -- the target's own dates and size at the time the link was made
//! (a classic proof that a file existed, even when it is gone), its local or
//! network path, volume serial number and label, and the distributed-link
//! tracker (machine name, volume and file ids, MAC address and creation
//! time hidden in the version-1 GUIDs). Shown as properties groups.
//!
//! The shell item list (`ITEMIDLIST`, read by `artifacts::shellitem`, the
//! shellbags' reader) gives a path to a link that has no LinkInfo (a folder,
//! a drive, a removed device); the extra-data blocks read are the tracker,
//! the environment-variable target, the known folder and the compatibility
//! shim layer. The others are skipped.

use std::sync::Arc;

use super::{ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::artifacts::shellitem;
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};

const HEADER_LEN: usize = 0x4C;
/// A shortcut is a few hundred bytes; a bound keeps a hostile file cheap.
const MAX_LEN: u64 = 1 << 20;
const CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

pub fn is_lnk(head: &[u8]) -> bool {
    head.len() >= 20 && head[..4] == [0x4C, 0, 0, 0] && head[4..20] == CLSID
}

type Group = Vec<(String, String)>;

fn cstr(b: &[u8], at: usize, unicode: bool) -> Option<String> {
    let s = b.get(at..)?;
    Some(if unicode {
        let u: Vec<u16> = s
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        String::from_utf16_lossy(&u)
    } else {
        // The system code page isn't recorded: Latin-1 is the honest floor.
        s.iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as char)
            .collect()
    })
}

fn push(g: &mut Group, code: &str, v: impl Into<String>) {
    let v = v.into();
    if !v.is_empty() {
        g.push((code.into(), v));
    }
}

fn attributes(flags: u32) -> String {
    const NAMES: [(u32, &str); 9] = [
        (0x1, "read-only"),
        (0x2, "hidden"),
        (0x4, "system"),
        (0x10, "directory"),
        (0x20, "archive"),
        (0x100, "temporary"),
        (0x200, "sparse"),
        (0x400, "reparse point"),
        (0x800, "compressed"),
    ];
    NAMES
        .iter()
        .filter(|(m, _)| flags & m != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(", ")
}

fn guid(b: &[u8]) -> Option<String> {
    let b: &[u8; 16] = b.get(..16)?.try_into().ok()?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32::from_le_bytes(b[0..4].try_into().ok()?),
        u16::from_le_bytes(b[4..6].try_into().ok()?),
        u16::from_le_bytes(b[6..8].try_into().ok()?),
        b[8],
        b[9],
        b[10..]
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    ))
}

/// A version-1 (time-based) GUID's creation time and node (MAC address).
fn guid_v1(b: &[u8]) -> Option<(String, String)> {
    let b = b.get(..16)?;
    let hi = le16(b, 6)?;
    if hi >> 12 != 1 {
        return None;
    }
    let ticks =
        (u64::from(hi & 0x0FFF) << 48) | (u64::from(le16(b, 4)?) << 32) | u64::from(le32(b, 0)?);
    // 100 ns ticks since 1582-10-15, i.e. 6 653 years of FILETIME before 1601.
    const GREGORIAN_TO_FILETIME: u64 = 5_748_192_000_000_000;
    let when = filetime_utc(ticks.checked_sub(GREGORIAN_TO_FILETIME)?)?;
    let mac = b[10..16]
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    Some((when, mac))
}

pub fn parse(b: &[u8]) -> Option<Vec<(String, Group)>> {
    if !is_lnk(b) || b.len() < HEADER_LEN {
        return None;
    }
    let flags = le32(b, 0x14)?;
    let unicode = flags & 0x80 != 0;
    let mut link = Group::new();
    for (code, at) in [
        ("targetCreated", 0x1C),
        ("targetAccessed", 0x24),
        ("targetModified", 0x2C),
    ] {
        if let Some(d) = filetime_utc(le64(b, at)?) {
            push(&mut link, code, d);
        }
    }
    push(&mut link, "targetSize", format!("{} bytes", le32(b, 0x34)?));
    push(&mut link, "attributes", attributes(le32(b, 0x18)?));
    let show = match le32(b, 0x3C)? {
        1 => "normal",
        3 => "maximized",
        7 => "minimized",
        _ => "",
    };
    push(&mut link, "showWindow", show);

    let mut pos = HEADER_LEN;
    let mut target = Group::new();
    if flags & 0x1 != 0 {
        let size = usize::from(le16(b, pos)?);
        if let Some(list) = b.get(pos + 2..pos + 2 + size) {
            push(
                &mut target,
                "idListPath",
                shellitem::path_of(&shellitem::parse_list(list)),
            );
        }
        pos += 2 + size;
    }
    let mut volume = Group::new();
    if flags & 0x2 != 0 {
        let info = b.get(pos..)?;
        let size = le32(info, 0)? as usize;
        let hdr = le32(info, 4)? as usize;
        let info_flags = le32(info, 8)?;
        let opt = |o: usize| -> Option<usize> { Some(le32(info, o)? as usize).filter(|&v| v != 0) };
        if info_flags & 1 != 0 {
            let path = if hdr >= 0x24 {
                opt(0x1C).and_then(|o| cstr(info, o, true))
            } else {
                None
            }
            .or_else(|| opt(0x10).and_then(|o| cstr(info, o, false)));
            push(&mut target, "localPath", path.unwrap_or_default());
            if let Some(v) = opt(0xC).and_then(|o| info.get(o..)) {
                const DRIVES: [&str; 7] = [
                    "unknown",
                    "no root",
                    "removable",
                    "fixed",
                    "network",
                    "CD-ROM",
                    "RAM disk",
                ];
                push(
                    &mut volume,
                    "driveType",
                    DRIVES.get(le32(v, 4)? as usize).copied().unwrap_or(""),
                );
                push(
                    &mut volume,
                    "volumeSerial",
                    format!("{:04X}-{:04X}", le32(v, 8)? >> 16, le32(v, 8)? & 0xFFFF),
                );
                let label = match le32(v, 12)? {
                    0x14 => le32(v, 16).and_then(|o| cstr(v, o as usize, true)),
                    o => cstr(v, o as usize, false),
                };
                push(&mut volume, "volumeLabel", label.unwrap_or_default());
            }
        }
        if info_flags & 2 != 0 {
            if let Some(n) = opt(0x14).and_then(|o| info.get(o..)) {
                let name = le32(n, 8)? as usize;
                push(
                    &mut target,
                    "networkShare",
                    cstr(n, name, false).unwrap_or_default(),
                );
            }
            let suffix = opt(0x18)
                .and_then(|o| cstr(info, o, false))
                .unwrap_or_default();
            push(&mut target, "pathSuffix", suffix);
        }
        pos += size;
    }

    // String data: a counted string each, in this order.
    let mut text = |present: bool, code: &str, g: &mut Group| -> Option<()> {
        if present {
            let n = usize::from(le16(b, pos)?);
            pos += 2;
            let width = if unicode { 2 } else { 1 };
            let s = b.get(pos..pos + n * width)?;
            pos += n * width;
            push(g, code, cstr(s, 0, unicode).unwrap_or_default());
        }
        Some(())
    };
    let mut strings = Group::new();
    let _ = (|| {
        text(flags & 0x4 != 0, "description", &mut strings)?;
        text(flags & 0x8 != 0, "relativePath", &mut target)?;
        text(flags & 0x10 != 0, "workingDir", &mut target)?;
        text(flags & 0x20 != 0, "arguments", &mut target)?;
        text(flags & 0x40 != 0, "iconLocation", &mut strings)
    })();

    // Extra data: size + signature blocks until a size below 4.
    let mut tracker = Group::new();
    while let (Some(size), Some(sig)) = (le32(b, pos), le32(b, pos + 4)) {
        let size = size as usize;
        if size < 8 {
            break;
        }
        if sig == 0xA000_0003 && size >= 0x60 {
            let blk = &b[pos..(pos + size).min(b.len())];
            if let Some(machine) = blk.get(16..32).and_then(|m| cstr(m, 0, false)) {
                push(&mut tracker, "machineId", machine);
            }
            for (code, off) in [
                ("volumeId", 32),
                ("fileId", 48),
                ("birthVolumeId", 64),
                ("birthFileId", 80),
            ] {
                if let Some(g) = blk.get(off..).and_then(guid) {
                    push(&mut tracker, code, g);
                }
            }
            if let Some((when, mac)) = blk.get(48..).and_then(guid_v1) {
                push(&mut tracker, "linkCreatedFromId", when);
                push(&mut tracker, "macAddress", mac);
            }
        }
        let blk = &b[pos..(pos + size).min(b.len())];
        match sig {
            // Target through environment variables: ANSI then Unicode.
            0xA000_0001 => {
                let unicode = blk
                    .get(268..)
                    .and_then(|s| cstr(s, 0, true).filter(|s| !s.is_empty()));
                let ansi = blk.get(8..268).and_then(|s| cstr(s, 0, false));
                push(
                    &mut target,
                    "environmentTarget",
                    unicode.or(ansi).unwrap_or_default(),
                );
            }
            0xA000_0008 => push(
                &mut strings,
                "shimLayer",
                blk.get(8..)
                    .and_then(|s| cstr(s, 0, true))
                    .unwrap_or_default(),
            ),
            0xA000_000B => push(
                &mut target,
                "knownFolder",
                blk.get(8..).and_then(guid).unwrap_or_default(),
            ),
            _ => {}
        }
        pos += size;
    }

    link.extend(strings);
    let groups: Vec<_> = [
        ("lnk", link),
        ("lnkTarget", target),
        ("lnkVolume", volume),
        ("lnkTracker", tracker),
    ]
    .into_iter()
    .filter(|(_, g)| !g.is_empty())
    .map(|(n, g)| (n.to_string(), g))
    .collect();
    Some(groups)
}

pub struct LnkViewer;

impl ViewerProvider for LnkViewer {
    fn name(&self) -> &'static str {
        "lnk"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        is_lnk(head)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let bytes = source.read_range(0..source.len().min(MAX_LEN))?;
        Ok(parse(&bytes).map(|groups| {
            ViewerOutput::content(
                "lnk",
                ViewerContent::Properties { groups },
                0,
                1,
                Vec::new(),
            )
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn ft(unix: u64) -> [u8; 8] {
        ((unix + 11_644_473_600) * 10_000_000).to_le_bytes()
    }

    /// A shortcut with a local path, a volume, a relative path, arguments
    /// and a tracker block whose file id is a version-1 GUID.
    pub(crate) fn sample() -> Vec<u8> {
        let mut b = vec![0x4C, 0, 0, 0];
        b.extend(CLSID);
        b.extend((0x2 | 0x8 | 0x20 | 0x80u32).to_le_bytes()); // LinkInfo, rel path, args, unicode
        b.extend(0x20u32.to_le_bytes());
        b.extend(ft(1_700_000_000));
        b.extend(ft(1_700_000_100));
        b.extend(ft(1_700_000_200));
        b.extend(4096u32.to_le_bytes());
        b.extend([0; 4]);
        b.extend(1u32.to_le_bytes());
        b.resize(HEADER_LEN, 0);
        // LinkInfo: header 0x1C, volume id then local base path.
        let label = b"DATA\0";
        let volume_id = [
            (0x10 + label.len() as u32).to_le_bytes().to_vec(),
            3u32.to_le_bytes().to_vec(),
            0xAABB_CCDDu32.to_le_bytes().to_vec(),
            0x10u32.to_le_bytes().to_vec(),
            label.to_vec(),
        ]
        .concat();
        let path = b"C:\\Docs\\a.txt\0";
        let vol_off = 0x1Cu32;
        let path_off = vol_off + volume_id.len() as u32;
        let info_len = path_off + path.len() as u32 + 1;
        let mut info = [info_len, 0x1C, 1, vol_off, path_off, 0, 0]
            .map(u32::to_le_bytes)
            .concat();
        info.extend(&volume_id);
        info.extend(path);
        info.push(0);
        b.extend(info);
        for s in ["..\\a.txt", "/x"] {
            let u: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            b.extend((s.len() as u16).to_le_bytes());
            b.extend(u);
        }
        // Tracker.
        let mut t = vec![];
        t.extend(0x60u32.to_le_bytes());
        t.extend(0xA000_0003u32.to_le_bytes());
        t.extend(0x58u32.to_le_bytes());
        t.extend(0u32.to_le_bytes());
        let mut m = b"desktop-1".to_vec();
        m.resize(16, 0);
        t.extend(m);
        t.extend([1; 16]); // volume id (droid)
                           // File id: v1 GUID, ticks for 2023-11-14 22:13:20 UTC.
        let ticks = (1_700_000_000u64 + 11_644_473_600) * 10_000_000 + 5_748_192_000_000_000;
        t.extend((ticks as u32).to_le_bytes());
        t.extend(((ticks >> 32) as u16).to_le_bytes());
        t.extend((((ticks >> 48) as u16 & 0x0FFF) | 0x1000).to_le_bytes());
        t.extend([0x80, 0x01]);
        t.extend([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]);
        t.extend([2; 32]);
        b.extend(t);
        b.extend([0; 4]);
        b
    }

    fn get<'a>(groups: &'a [(String, Group)], g: &str, code: &str) -> Option<&'a str> {
        groups
            .iter()
            .find(|(n, _)| n == g)?
            .1
            .iter()
            .find(|(c, _)| c == code)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn reads_target_volume_and_tracker() {
        let g = parse(&sample()).unwrap();
        assert_eq!(
            get(&g, "lnk", "targetModified"),
            Some("2023-11-14 22:16:40")
        );
        assert_eq!(get(&g, "lnk", "targetSize"), Some("4096 bytes"));
        assert_eq!(get(&g, "lnkTarget", "localPath"), Some("C:\\Docs\\a.txt"));
        assert_eq!(get(&g, "lnkTarget", "relativePath"), Some("..\\a.txt"));
        assert_eq!(get(&g, "lnkTarget", "arguments"), Some("/x"));
        assert_eq!(get(&g, "lnkVolume", "volumeSerial"), Some("AABB-CCDD"));
        assert_eq!(get(&g, "lnkVolume", "volumeLabel"), Some("DATA"));
        assert_eq!(get(&g, "lnkVolume", "driveType"), Some("fixed"));
        assert_eq!(get(&g, "lnkTracker", "machineId"), Some("desktop-1"));
        assert_eq!(
            get(&g, "lnkTracker", "macAddress"),
            Some("de:ad:be:ef:00:01")
        );
        assert_eq!(
            get(&g, "lnkTracker", "linkCreatedFromId"),
            Some("2023-11-14 22:13:20")
        );
    }

    /// A link to a folder: only an ID list (This PC, `C:\\`, `Docs`), and a
    /// target through an environment variable, a known folder and a shim.
    #[test]
    fn a_link_with_only_an_id_list_has_a_path() {
        let item = |class: u8, body: &[u8]| {
            let mut i = ((body.len() + 3) as u16).to_le_bytes().to_vec();
            i.push(class);
            i.extend(body);
            i
        };
        let mut list = item(
            0x1F,
            &[
                &[0x50][..],
                &[
                    0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B,
                    0x30, 0x30, 0x9D,
                ],
            ]
            .concat(),
        );
        list.extend(item(0x2F, b"C:\\\0"));
        // Folder: a pad byte, size, FAT date and time, attributes, the name.
        let mut folder = vec![0, 0, 0, 0, 0, 0x21, 0x5A, 0, 0, 0x10, 0];
        folder.extend(b"Docs\0");
        list.extend(item(0x31, &folder[..]));
        list.extend([0, 0]);
        let mut b = vec![0x4C, 0, 0, 0];
        b.extend(CLSID);
        b.extend(0x1u32.to_le_bytes()); // an ID list only
        b.resize(HEADER_LEN, 0);
        b.extend((list.len() as u16).to_le_bytes());
        b.extend(&list);
        // Environment block: ANSI 260 bytes, then Unicode 520 bytes.
        let mut env = vec![0u8; 0x314];
        env[..4].copy_from_slice(&0x314u32.to_le_bytes());
        env[4..8].copy_from_slice(&0xA000_0001u32.to_le_bytes());
        env[8..8 + 11].copy_from_slice(b"%TEMP%\\a.db");
        for (i, u) in "%TEMP%\\a.db".encode_utf16().enumerate() {
            env[268 + 2 * i..270 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
        b.extend(env);
        let mut shim = vec![0u8; 8 + 2 * 8];
        let shim_len = shim.len() as u32;
        shim[..4].copy_from_slice(&shim_len.to_le_bytes());
        shim[4..8].copy_from_slice(&0xA000_0008u32.to_le_bytes());
        for (i, u) in "WIN7RTM".encode_utf16().enumerate() {
            shim[8 + 2 * i..10 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
        b.extend(shim);
        b.extend([0; 4]);
        let g = parse(&b).unwrap();
        assert_eq!(get(&g, "lnkTarget", "idListPath"), Some("C:\\Docs"));
        assert_eq!(
            get(&g, "lnkTarget", "environmentTarget"),
            Some("%TEMP%\\a.db")
        );
        assert_eq!(get(&g, "lnk", "shimLayer"), Some("WIN7RTM"));
        for n in 0..b.len() {
            let _ = parse(&b[..n]);
        }
    }

    #[test]
    fn truncated_or_foreign_input_never_panics() {
        let s = sample();
        for n in 0..s.len() {
            let _ = parse(&s[..n]);
        }
        assert!(parse(b"not a link at all, definitely not").is_none());
    }
}
