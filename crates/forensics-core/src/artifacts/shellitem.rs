//! Shell items (`ITEMIDLIST`, "PIDL"): how Explorer stores a location -- a
//! list of items, one per folder level, each with its own name and dates.
//! The registry keeps them in the MRU lists of the file dialogs and in the
//! shellbags (`BagMRU`): the names of folders a user browsed, even long
//! after the folders are gone. Layouts: libyal/libfwsi, "Windows Shell Item
//! format" (`docs/artefacts-windows.md`). Only what a path and its dates
//! need is read; the rest of an item is skipped, never guessed at.

use crate::filesystem::archive::{le16, le32};

/// An item's name read at most this long (characters).
const MAX_NAME: usize = 1024;
/// Items of a list at most.
const MAX_ITEMS: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellItem {
    /// `root`, `volume`, `folder`, `file`, `network`, `uri`, `control_panel`
    /// or `other` (an item that carries its properties; or one not decoded,
    /// then the class byte is in the name).
    pub kind: &'static str,
    /// What the item is called: the long name when it has one.
    pub name: String,
    /// FAT date-times (the machine's local time, two-second resolution).
    pub modified: Option<String>,
    pub created: Option<String>,
    pub accessed: Option<String>,
}

/// A FAT date and time (`date` u16, `time` u16) as `YYYY-MM-DD HH:MM:SS`.
fn fat(date: u16, time: u16) -> Option<String> {
    if date == 0 {
        return None;
    }
    let (d, mo, y) = (date & 0x1F, (date >> 5) & 0xF, 1980 + (date >> 9));
    let (s, mi, h) = ((time & 0x1F) * 2, (time >> 5) & 0x3F, time >> 11);
    ((1..=31).contains(&d) && (1..=12).contains(&mo) && h < 24 && mi < 60 && s < 60)
        .then(|| format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}"))
}

fn fat_at(b: &[u8], at: usize) -> Option<String> {
    fat(le16(b, at)?, le16(b, at + 2)?)
}

/// A NUL-terminated UTF-16 string from `at`.
fn utf16z(b: &[u8], at: usize) -> Option<String> {
    let s = b.get(at..)?;
    let units: Vec<u16> = s
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take(MAX_NAME)
        .take_while(|&u| u != 0)
        .collect();
    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
}

/// A NUL-terminated byte string from `at`, as Latin-1 (the code page isn't
/// recorded).
fn ascii_z(b: &[u8], at: usize) -> Option<String> {
    let s = b.get(at..)?;
    let t: String = s
        .iter()
        .take(MAX_NAME)
        .take_while(|&&c| c != 0)
        .map(|&c| c as char)
        .collect();
    (!t.is_empty()).then_some(t)
}

fn guid(b: &[u8]) -> Option<String> {
    let g = b.get(..16)?;
    Some(format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        u32::from_le_bytes(g[0..4].try_into().ok()?),
        u16::from_le_bytes(g[4..6].try_into().ok()?),
        u16::from_le_bytes(g[6..8].try_into().ok()?),
        g[8],
        g[9],
        g[10..]
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<String>()
    ))
}

/// The folders Explorer names by GUID, as it shows them.
fn known_folder(guid: &str) -> Option<&'static str> {
    Some(match guid {
        "20D04FE0-3AEA-1069-A2D8-08002B30309D" => "This PC",
        "21EC2020-3AEA-1069-A2DD-08002B30309D" => "Control Panel",
        "208D2C60-3AEA-1069-A2D7-08002B30309D" | "F02C1A0D-BE21-4350-88B0-7367FC96EF3C" => {
            "Network"
        }
        "645FF040-5081-101B-9F08-00AA002F954E" => "Recycle Bin",
        "450D8FBA-AD25-11D0-98A8-0800361B1103" => "My Documents",
        "59031A47-3F72-44A7-89C5-5595FE6B30EE" => "User profile",
        "B4BFCC3A-DB2C-424C-B029-7FE99A87C641" => "Desktop",
        "374DE290-123F-4565-9164-39C4925E467B" => "Downloads",
        "031E4825-7B94-4DC3-B131-E946B44C8DD5" => "Libraries",
        // The Control Panel's category view, and two of its pages.
        "26EE0668-A00A-44D7-9371-BEB064C98683" => "Control Panel",
        "BB06C0E4-D293-4F75-8A90-CB05B6477EEE" => "System",
        "C555438B-3C23-4769-A71F-B6D3D9B6053A" => "Display",
        // The libraries (a Windows 7 delegate item names one).
        "7B0DB17D-9CD2-4A93-9733-46CC89022E7C" => "Documents",
        "2112AB0A-C86A-4FFE-A368-0DE96E47012E" => "Music",
        "A990AE9F-A03B-4E80-94BC-9912D7504104" => "Pictures",
        "491E922F-5643-4AF4-A7EB-4E7A138D8174" => "Videos",
        // The folders Windows 10 lists under "This PC".
        "0DB7E03F-FC29-4DC6-9020-FF41B59E513A" => "3D Objects",
        "679F85CB-0220-4080-B29B-5540CC05AAB6" => "Quick access",
        "7D83EE9B-2244-4E70-B1F5-5393042AF1E4" => "Downloads",
        "FDD39AD0-238F-46AF-ADB4-6C85480369C7" => "Documents",
        "4BD8D571-6D19-48D3-BE97-422220080E43" => "Music",
        "33E28130-4E1E-4676-835A-98395C3BC3BB" => "Pictures",
        "18989B1D-99B5-455B-841C-AB7C74E4DDFC" => "Videos",
        "A52BBA46-E9E1-435F-B3D9-28DAA648C0F6" => "OneDrive",
        "7B81BE6A-CE2B-4676-A29E-EB907A5126C5" => "Programs and Features",
        "60632754-C523-4B62-B45C-4172DA012619" => "User Accounts",
        "A8A91A66-3A7D-4424-8D24-04E180695C7A" => "Devices and Printers",
        "8E908FC9-BECC-40F6-915B-F4CA0E70D03D" => "Network and Sharing Center",
        "A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0" => "Documents",
        "1CF1260C-4DD0-4EBB-811F-33C572699FDE" => "Music",
        "3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA" => "Pictures",
        "A0953C92-50DC-43BF-BE83-3742FED03C9C" => "Videos",
        "018D5C66-4533-4307-9B53-224DE2ED1FE6" => "OneDrive",
        "D3162B92-9365-467A-956B-92703ACA08AF" => "Documents",
        "088E3905-0323-4B02-9826-5D99428E115F" => "Downloads",
        "3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE" => "Music",
        "24AD3AD4-A569-4530-98E1-AB02F9417AA8" => "Pictures",
        "F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A" => "Videos",
        _ => return None,
    })
}

/// Where the long name sits in a `0xBEEF0004` block of `version`, best guess
/// first. Windows XP (version 3): right after the dates (0x12, or 0x14 when a
/// two-byte field precedes it). Later versions put the long name after the
/// NTFS file reference and fixed fields, further each time: **0x26 in version
/// 7 (Vista), 0x2A in 8 (Windows 7), 0x2E in 9 and later (Windows 8, 10)** --
/// and the identifier at +0x10 is that very offset, which is what tells the
/// layouts apart (a name read a few bytes too far is still printable: "ueCrypt"
/// for "TrueCrypt"). The version's own offset follows, then the others only as
/// a last resort (some Windows 8 items are a few bytes further).
fn name_offsets(version: u16, ident: u16) -> Vec<usize> {
    if version <= 6 {
        return vec![0x12, 0x14];
    }
    let own = match version {
        7 => 0x26,
        8 => 0x2A,
        _ => 0x2E,
    };
    let mut out = Vec::new();
    let ident = usize::from(ident);
    if (0x24..=0x40).contains(&ident) && ident % 2 == 0 {
        out.push(ident);
    }
    for o in [own, 0x2A, 0x2E, 0x26, 0x28, 0x2C, 0x30, 0x32, 0x34] {
        if !out.contains(&o) {
            out.push(o);
        }
    }
    out
}

/// The extension block `0xBEEF0004` of a file entry (found by its
/// signature): the created and accessed dates and the long name.
fn extension(item: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    // Blocks follow the primary name; the signature sits 4 bytes into one.
    let Some(sig_at) = (14..item.len().saturating_sub(8))
        .find(|&i| item.get(i..i + 4) == Some(&[0x04, 0x00, 0xEF, 0xBE]))
    else {
        return (None, None, None);
    };
    let start = sig_at - 4;
    let version = le16(item, start + 2).unwrap_or(0);
    let created = fat_at(item, start + 8);
    let accessed = fat_at(item, start + 12);
    let ident = le16(item, start + 16).unwrap_or(0);
    let name = name_offsets(version, ident)
        .into_iter()
        .find_map(|o| utf16z(item, start + o).filter(|n| n.chars().all(|c| !c.is_control())));
    (created, accessed, name)
}

/// The Control Panel's categories (Windows Vista and 7), by their number.
fn control_panel_category(id: u32) -> Option<&'static str> {
    Some(match id {
        0 => "All Control Panel Items",
        1 => "Appearance and Personalization",
        2 => "Hardware and Sound",
        3 => "Network and Internet",
        4 => "Sound, Speech and Audio Devices",
        5 => "System and Security",
        6 => "Clock, Language, and Region",
        7 => "Ease of Access",
        8 => "Programs",
        9 => "User Accounts and Family Safety",
        10 => "Security",
        11 => "Mobile PC",
        _ => return None,
    })
}

/// The `PKEY_ItemNameDisplay` storage ({B725F130-47EF-101A-A5F1-02608C9EEBAC}).
const ITEM_NAME_STORAGE: [u8; 16] = [
    0x30, 0xF1, 0x25, 0xB7, 0xEF, 0x47, 0x1A, 0x10, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC,
];
/// Its property id: the name Explorer shows.
const ITEM_NAME_ID: u32 = 10;
/// A string property's type (`VT_LPWSTR`).
const VT_LPWSTR: u16 = 0x1F;
/// Property storages walked at most in an item.
const MAX_STORAGES: usize = 64;

/// The name Explorer shows for an item that carries its properties
/// ([MS-PROPSTORE] serialized storages, signature `1SPS`): the string
/// property 10 of {B725F130-...}. Walks the storages from the first
/// signature -- each is `size`, `1SPS`, the format GUID, then properties
/// `size, id, reserved, vt, padding, value` until a zero size -- and stops at
/// anything that doesn't fit.
fn property_name(item: &[u8]) -> Option<String> {
    let sig = (4..item.len().saturating_sub(4)).find(|&i| item.get(i..i + 4) == Some(b"1SPS"))?;
    let mut at = sig - 4;
    for _ in 0..MAX_STORAGES {
        let size = le32(item, at)? as usize;
        if size < 24 || item.get(at + 4..at + 8) != Some(b"1SPS") {
            return None;
        }
        let end = at.checked_add(size)?.min(item.len());
        if item.get(at + 8..at + 24) == Some(&ITEM_NAME_STORAGE[..]) {
            let mut p = at + 24;
            while p + 13 <= end {
                let value_size = le32(item, p)? as usize;
                if value_size < 13 {
                    break;
                }
                if le32(item, p + 4)? == ITEM_NAME_ID && le16(item, p + 9)? == VT_LPWSTR {
                    let chars = le32(item, p + 13)? as usize;
                    let text = item.get(p + 17..(p + 17).checked_add(chars.checked_mul(2)?)?)?;
                    let units: Vec<u16> = text
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    return (!units.is_empty()).then(|| String::from_utf16_lossy(&units));
                }
                p += value_size;
            }
        }
        at += size;
    }
    None
}

/// An entry of a compressed folder (a `.zip` browsed in Explorer): the shell
/// extension's own items, of varying class (`0x00`, `0x1F`, `0x7E`), all
/// carry `FF FF 00 00`, the name's length and the path's length (`u32`
/// each), then the name and the path inside the archive, UTF-16 and
/// NUL-ended. Read from the layout seen on real lists, not from a published
/// description: anything that doesn't fit is left to the other readers.
fn archive_entry_name(item: &[u8]) -> Option<String> {
    let at = (4..item.len().saturating_sub(12))
        .find(|&i| item.get(i..i + 4) == Some(&[0xFF, 0xFF, 0, 0]))?;
    let chars = le32(item, at + 4)? as usize;
    if chars == 0 || chars > 260 {
        return None;
    }
    let text = item.get(at + 12..(at + 12).checked_add(chars * 2)?)?;
    let units: Vec<u16> = text
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let name = String::from_utf16(&units).ok()?;
    let name = name.trim_end_matches(['\0', '/']);
    // A real name: printable, no control characters.
    (!name.is_empty() && !name.chars().any(char::is_control)).then(|| name.to_string())
}

/// An item of class `0x00`: Windows 7's delegate items (library folders and
/// the like: signature `0x23FEBBEE` at +6, the folder's GUID at +14) and the
/// items that carry their properties (`1SPS`).
fn class_zero(item: &[u8]) -> Option<(&'static str, String)> {
    if le32(item, 6) == Some(0x23FE_BBEE) {
        let g = guid(item.get(14..)?)?;
        return Some((
            "folder",
            known_folder(&g).map_or_else(|| format!("{{{g}}}"), String::from),
        ));
    }
    property_name(item).map(|n| ("other", n))
}

/// One item (without its size field).
fn parse_item(item: &[u8]) -> Option<ShellItem> {
    let class = *item.get(2)?;
    let mut out = ShellItem::default();
    match class {
        // A root folder is 20 bytes: sort index, GUID. A longer one (Windows 8
        // and later, for a removable drive) carries a drive letter instead
        // of a GUID: `F:\` is found inside.
        0x1F if item.len() > 20 => {
            if let Some(name) = archive_entry_name(item) {
                out.kind = "folder";
                out.name = name;
                return Some(out);
            }
            let drive = item
                .windows(3)
                .skip(4)
                .find(|w| w[0].is_ascii_alphabetic() && w[1] == b':' && w[2] == b'\\')
                .map(|w| format!("{}:\\", w[0] as char));
            match drive {
                Some(d) => {
                    out.kind = "volume";
                    out.name = d;
                }
                None => {
                    let g = guid(item.get(4..)?)?;
                    out.kind = "root";
                    // A long item with a GUID nobody knows is not a root
                    // folder (a property-store view, say): not a made-up name.
                    out.name = match known_folder(&g) {
                        Some(n) => n.to_string(),
                        None => match property_name(item) {
                            Some(n) => n,
                            None if item.len() > 0x40 => "<item 0x1f>".to_string(),
                            None => format!("{{{g}}}"),
                        },
                    };
                }
            }
        }
        0x1F => {
            let g = guid(item.get(4..)?)?;
            out.kind = "root";
            out.name = known_folder(&g).map_or_else(|| format!("{{{g}}}"), String::from);
        }
        // Windows 8 and later: a folder Explorer names by GUID (a library, a
        // known folder, OneDrive...), laid out like a root folder -- sort
        // index, GUID -- but with a class in the drives' range: its GUID
        // read as an ASCII name gave binary garbage.
        0x2E if item.len() >= 20 => {
            let g = guid(item.get(4..)?)?;
            out.kind = "root";
            out.name = known_folder(&g).map_or_else(|| format!("{{{g}}}"), String::from);
        }
        0x20..=0x2F => {
            out.kind = "volume";
            out.name = ascii_z(item, 3)?;
        }
        0x30..=0x3F => {
            out.kind = if class & 0x01 != 0 { "folder" } else { "file" };
            out.modified = fat_at(item, 8);
            let primary = if class & 0x04 != 0 {
                utf16z(item, 14)
            } else {
                ascii_z(item, 14)
            };
            let (created, accessed, long) = extension(item);
            out.created = created;
            out.accessed = accessed;
            out.name = long.or(primary)?;
        }
        // A Control Panel category: signature 0x39DE2184, its number.
        0x01 if le32(item, 4) == Some(0x39DE_2184) => {
            out.kind = "control_panel";
            let id = le32(item, 8)?;
            out.name =
                control_panel_category(id).map_or_else(|| format!("Category {id}"), String::from);
        }
        0x00 | 0x7E if archive_entry_name(item).is_some() => {
            out.kind = "folder";
            out.name = archive_entry_name(item)?;
        }
        0x00 if class_zero(item).is_some() => {
            let (kind, name) = class_zero(item)?;
            out.kind = kind;
            out.name = name;
        }
        // The high bit: names also carried in Unicode after the ASCII ones.
        0x40..=0x4F | 0xC0..=0xCF => {
            out.kind = "network";
            out.name = ascii_z(item, 5)?;
        }
        0x61 => {
            out.kind = "uri";
            out.name = ascii_z(item, 4).unwrap_or_default();
        }
        0x71 => {
            out.kind = "control_panel";
            out.name = guid(item.get(14..)?)
                .map(|g| known_folder(&g).map_or_else(|| format!("{{{g}}}"), String::from))
                .unwrap_or_default();
        }
        other => {
            out.kind = "other";
            out.name = format!("<item {other:#04x}>");
        }
    }
    Some(out)
}

/// The items of an `ITEMIDLIST`: each is a `u16` size (itself included),
/// then its bytes; a zero size ends the list. Stops at the first item that
/// doesn't fit.
pub fn parse_list(b: &[u8]) -> Vec<ShellItem> {
    let mut out = Vec::new();
    let mut at = 0;
    while out.len() < MAX_ITEMS {
        let Some(size) = le16(b, at).map(usize::from) else {
            break;
        };
        if size < 3 {
            break;
        }
        let Some(item) = b.get(at..at + size) else {
            break;
        };
        if let Some(it) = parse_item(item) {
            out.push(it);
        }
        at += size;
    }
    out
}

/// The items as a path: `C:\Users\a\Documents`, or `This PC\Docs`.
pub fn path_of(items: &[ShellItem]) -> String {
    let mut path = String::new();
    for it in items {
        // "This PC" and the desktop are where every path starts.
        if it.kind == "root" && path.is_empty() && matches!(it.name.as_str(), "This PC" | "Desktop")
        {
            continue;
        }
        // A network share carries its whole UNC path (`\\\\server\\share`): it
        // replaces the "Network\\server" built so far.
        if it.kind == "network" && it.name.starts_with("\\\\") {
            path.clear();
        }
        if !path.is_empty() && !path.ends_with('\\') {
            path.push('\\');
        }
        path.push_str(&it.name);
    }
    path
}

/// A PIDL's own size when a longer blob holds it plus more (a registry
/// value may carry trailing data): not needed here, kept for clarity.
#[allow(dead_code)]
fn _size(b: &[u8]) -> Option<u32> {
    le32(b, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(body: Vec<u8>) -> Vec<u8> {
        let mut v = ((body.len() + 2) as u16).to_le_bytes().to_vec();
        v.extend(body);
        v
    }

    fn u16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn root_this_pc() -> Vec<u8> {
        // 0x1F, sort index, then the GUID 20D04FE0-3AEA-1069-A2D8-08002B30309D.
        let mut b = vec![0x1F, 0x50];
        b.extend([
            0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30,
            0x30, 0x9D,
        ]);
        item(b)
    }

    fn drive(letter: &str) -> Vec<u8> {
        let mut b = vec![0x2F];
        b.extend(letter.as_bytes());
        b.extend([0; 20]);
        item(b)
    }

    /// A folder (0x31) with an XP-style 0xBEEF0004 block (version 3) naming
    /// it, FAT dates inside.
    fn folder(short: &str, long: &str) -> Vec<u8> {
        let date = ((2023 - 1980) << 9 | 11 << 5 | 14) as u16; // 2023-11-14
        let time = ((22 << 11) | (13 << 5) | 10) as u16; // 22:13:20
        let mut b = vec![0x31, 0, 0, 0, 0, 0];
        b.extend(date.to_le_bytes());
        b.extend(time.to_le_bytes());
        b.extend(0x10u16.to_le_bytes());
        b.extend(short.as_bytes());
        b.push(0);
        if b.len() % 2 == 1 {
            b.push(0);
        }
        // Block: size, version 3, signature, created, accessed, unknown, name.
        let mut blk = vec![0u8; 2];
        blk.extend(3u16.to_le_bytes());
        blk.extend([0x04, 0x00, 0xEF, 0xBE]);
        blk.extend(date.to_le_bytes());
        blk.extend(time.to_le_bytes());
        blk.extend(date.to_le_bytes());
        blk.extend(time.to_le_bytes());
        blk.extend([0, 0]);
        blk.extend(u16z(long));
        let size = (blk.len() + 2) as u16;
        blk[..2].copy_from_slice(&size.to_le_bytes());
        b.extend(blk);
        item(b)
    }

    /// A folder (0x31) with a Vista-and-later 0xBEEF0004 block: `version`, the
    /// identifier `ident` at +0x10 (the long name's offset, as Windows writes
    /// it), the name at `at` -- the bytes between zero, as the NTFS file
    /// reference and the other fixed fields are of no use here.
    fn folder_vista(version: u16, ident: u16, at: usize, short: &str, long: &str) -> Vec<u8> {
        let mut b = vec![0x31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0];
        b.extend(short.as_bytes());
        b.push(0);
        if b.len() % 2 == 1 {
            b.push(0);
        }
        let mut blk = vec![0u8; 2];
        blk.extend(version.to_le_bytes());
        blk.extend([0x04, 0x00, 0xEF, 0xBE]);
        blk.extend([0u8; 8]); // created, accessed
        blk.extend(ident.to_le_bytes());
        blk.resize(at, 0);
        blk.extend(u16z(long));
        // The offset of the block's start, closing it.
        blk.extend([0x14, 0x00]);
        let size = (blk.len() + 2) as u16;
        blk[..2].copy_from_slice(&size.to_le_bytes());
        b.extend(blk);
        item(b)
    }

    /// The long name is where the layout of its version puts it, never a few
    /// bytes further: read at 0x2E, Windows 7's "TrueCrypt" gave "ueCrypt",
    /// "Users" gave "ers", "Windows" "ndows" -- printable, so accepted.
    #[test]
    fn the_long_name_is_read_where_its_version_puts_it() {
        for (version, ident, at) in [
            (7, 0x26, 0x26),
            (8, 0x2A, 0x2A),
            (9, 0x2E, 0x2E),
            (10, 0x2E, 0x2E),
        ] {
            for long in [
                "TrueCrypt",
                "Users",
                "Windows",
                "New Price List.txt",
                "PDFs",
            ] {
                let list = [
                    drive("J"),
                    folder_vista(version, ident, at, "TRUECR~1", long),
                ]
                .concat();
                let items = parse_list(&list);
                assert_eq!(items[1].name, long, "version {version}");
            }
        }
        // An identifier Windows wrote that isn't one of ours: the version decides.
        let list = [
            drive("J"),
            folder_vista(8, 0, 0x2A, "TRUECR~1", "TrueCrypt"),
        ]
        .concat();
        assert_eq!(path_of(&parse_list(&list)), "J\\TrueCrypt");
        // Windows 8 items a few bytes further name their offset themselves.
        let list = [
            drive("J"),
            folder_vista(9, 0x30, 0x30, "TRUECR~1", "TrueCrypt"),
        ]
        .concat();
        assert_eq!(parse_list(&list)[1].name, "TrueCrypt");
        // The Libraries folder is named.
        let mut libraries = vec![0x1F, 0x42];
        libraries.extend([
            0x25, 0x48, 0x1E, 0x03, 0x94, 0x7B, 0xC3, 0x4D, 0xB1, 0x31, 0xE9, 0x46, 0xB4, 0x4C,
            0x8D, 0xD5,
        ]);
        assert_eq!(parse_list(&item(libraries))[0].name, "Libraries");
    }

    /// Real bytes (the shellbags of a Windows 7 exercise image).
    const CATEGORY_SYSTEM: &[u8] = &[
        0x0C, 0x00, 0x01, 0x00, 0x84, 0x21, 0xDE, 0x39, 0x05, 0x00, 0x00, 0x00,
    ];

    /// Real bytes (the shellbags of a Windows 7 exercise image).
    const DOWNLOADS: &[u8] = &[
        0x20, 0x00, 0x00, 0x00, 0x1A, 0x00, 0xEE, 0xBB, 0xFE, 0x23, 0x00, 0x00, 0x10, 0x00, 0x90,
        0xE2, 0x4D, 0x37, 0x3F, 0x12, 0x65, 0x45, 0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B,
        0x00, 0x00,
    ];

    /// Real bytes (the shellbags of a Windows 7 exercise image).
    const SCREEN_RESOLUTION: &[u8] = &[
        0xF7, 0x00, 0x00, 0x00, 0xF1, 0x00, 0x00, 0xEE, 0xEB, 0xBE, 0xE3, 0x00, 0x04, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x51, 0x00, 0x00, 0x00, 0x31, 0x53, 0x50, 0x53, 0x30, 0xF1, 0x25, 0xB7,
        0xEF, 0x47, 0x1A, 0x10, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 0x35, 0x00, 0x00,
        0x00, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00, 0x53,
        0x00, 0x63, 0x00, 0x72, 0x00, 0x65, 0x00, 0x65, 0x00, 0x6E, 0x00, 0x20, 0x00, 0x52, 0x00,
        0x65, 0x00, 0x73, 0x00, 0x6F, 0x00, 0x6C, 0x00, 0x75, 0x00, 0x74, 0x00, 0x69, 0x00, 0x6F,
        0x00, 0x6E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00, 0x31, 0x53,
        0x50, 0x53, 0x53, 0x7D, 0xEF, 0x0C, 0x64, 0xFA, 0xD1, 0x11, 0xA2, 0x03, 0x00, 0x00, 0xF8,
        0x1F, 0xED, 0xEE, 0x25, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x1F, 0x00, 0x00,
        0x00, 0x09, 0x00, 0x00, 0x00, 0x53, 0x00, 0x65, 0x00, 0x74, 0x00, 0x74, 0x00, 0x69, 0x00,
        0x6E, 0x00, 0x67, 0x00, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4D,
        0x00, 0x00, 0x00, 0x31, 0x53, 0x50, 0x53, 0x87, 0x27, 0xBF, 0x5C, 0xCF, 0x48, 0x08, 0x42,
        0xB9, 0x0E, 0xEE, 0x5E, 0x5D, 0x42, 0x02, 0x94, 0x31, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00,
        0x00, 0x00, 0x1F, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00, 0x44, 0x00, 0x69, 0x00, 0x73,
        0x00, 0x70, 0x00, 0x6C, 0x00, 0x61, 0x00, 0x79, 0x00, 0x2E, 0x00, 0x64, 0x00, 0x6C, 0x00,
        0x6C, 0x00, 0x2C, 0x00, 0x2D, 0x00, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    /// Real bytes (the shellbags of a Windows 7 exercise image).
    const DOCUMENTS_LIBRARY: &[u8] = &[
        0x74, 0x00, 0x00, 0x00, 0x1A, 0x00, 0xEE, 0xBB, 0xFE, 0x23, 0x00, 0x00, 0x10, 0x00, 0x7D,
        0xB1, 0x0D, 0x7B, 0xD2, 0x9C, 0x93, 0x4A, 0x97, 0x33, 0x46, 0xCC, 0x89, 0x02, 0x2E, 0x7C,
        0x00, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x00, 0x00, 0xEF, 0xBE, 0x00, 0x00, 0x00, 0x20, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x00, 0x2A,
        0x00, 0x00, 0x00, 0x19, 0x00, 0xEF, 0xBE, 0x7E, 0x47, 0xB3, 0xFB, 0xE4, 0xC9, 0x3B, 0x4B,
        0xA2, 0xBA, 0xD3, 0xF5, 0xD3, 0xCD, 0x46, 0xF9, 0x82, 0x07, 0xBA, 0x82, 0x7A, 0x5B, 0x69,
        0x45, 0xB5, 0xD7, 0xEC, 0x83, 0x08, 0x5F, 0x08, 0xCC, 0x20, 0x00,
    ];

    /// The items that carry no name of their own: a Control Panel category
    /// (a number), a delegate item (a known folder's GUID: the libraries,
    /// Downloads), an item with its properties (the name Explorer shows).
    /// Shown as `<item 0x00>` before; bytes from a real Windows 7 hive.
    #[test]
    fn category_delegate_and_property_items_are_named() {
        let named = |bytes: &[u8]| parse_list(bytes).remove(0);
        let cp = named(CATEGORY_SYSTEM);
        assert_eq!(
            (cp.kind, cp.name.as_str()),
            ("control_panel", "System and Security")
        );
        let dl = named(DOWNLOADS);
        assert_eq!((dl.kind, dl.name.as_str()), ("folder", "Downloads"));
        assert_eq!(named(DOCUMENTS_LIBRARY).name, "Documents");
        let sr = named(SCREEN_RESOLUTION);
        assert_eq!((sr.kind, sr.name.as_str()), ("other", "Screen Resolution"));
        // A category this table doesn't know keeps its number.
        let mut odd = CATEGORY_SYSTEM.to_vec();
        odd[8] = 99;
        assert_eq!(named(&odd).name, "Category 99");
        // Cut anywhere or damaged, they are never a panic, and a cut
        // property item gives no name rather than a wrong one.
        for bytes in [
            CATEGORY_SYSTEM,
            DOWNLOADS,
            DOCUMENTS_LIBRARY,
            SCREEN_RESOLUTION,
        ] {
            for cut in 0..bytes.len() {
                let mut b = bytes[..cut].to_vec();
                if cut >= 2 {
                    b[..2].copy_from_slice(&(cut as u16).to_le_bytes());
                }
                let _ = parse_list(&b);
            }
        }
        let mut cut = SCREEN_RESOLUTION[..60].to_vec();
        cut[..2].copy_from_slice(&60u16.to_le_bytes());
        assert_eq!(parse_list(&cut)[0].name, "<item 0x00>");
        // A path through them, as Explorer shows it.
        let list = [root_control_panel(), CATEGORY_SYSTEM.to_vec()].concat();
        assert_eq!(
            path_of(&parse_list(&list)),
            "Control Panel\\System and Security"
        );
    }

    fn root_control_panel() -> Vec<u8> {
        // 0x1F, sort index, the GUID 26EE0668-A00A-44D7-9371-BEB064C98683.
        let mut b = vec![0x1F, 0x00];
        b.extend([
            0x68, 0x06, 0xEE, 0x26, 0x0A, 0xA0, 0xD7, 0x44, 0x93, 0x71, 0xBE, 0xB0, 0x64, 0xC9,
            0x86, 0x83,
        ]);
        item(b)
    }

    #[test]
    fn a_path_is_the_names_of_its_items() {
        let mut list = root_this_pc();
        list.extend(drive("C:\\"));
        list.extend(folder("USERS", "Users"));
        list.extend(folder("DOCUME~1", "Documents partagés"));
        list.extend([0, 0]);
        let items = parse_list(&list);
        let kinds: Vec<&str> = items.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, ["root", "volume", "folder", "folder"]);
        assert_eq!(items[0].name, "This PC");
        assert_eq!(path_of(&items), "C:\\Users\\Documents partagés");
        assert_eq!(items[2].modified.as_deref(), Some("2023-11-14 22:13:20"));
        assert_eq!(items[2].created.as_deref(), Some("2023-11-14 22:13:20"));
    }

    #[test]
    fn a_guid_item_of_class_2e_is_a_folder_not_an_ascii_name() {
        // As found in the lists of a Windows 10: 0x2E, sort index 0x80,
        // then the GUID {3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA}, read as text before.
        let mut b = vec![0x2E, 0x80];
        b.extend_from_slice(&[
            0x53, 0x16, 0xDD, 0x3A, 0x32, 0xEB, 0xB0, 0x4C, 0xBB, 0xD7, 0xDF, 0xA0, 0xAB, 0xB5,
            0xAC, 0xCA,
        ]);
        let items = parse_list(&item(b.clone()));
        assert_eq!(items[0].name, "Pictures");
        assert_eq!(items[0].kind, "root");
        // An unknown GUID is shown as such.
        b[2] = 0x11;
        assert!(parse_list(&item(b))[0].name.starts_with('{'));
    }

    #[test]
    fn a_network_share_and_an_archive_entry_are_named() {
        // A share, class 0xC3 (names also in Unicode), as Windows 10
        // writes them: its whole UNC path replaces "Network\\server".
        let hex = "2d00c301c15c5c54455354312d50435c53686172655f31004d6963726f736f6674204e6574776f726b00000200";
        let share: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap())
            .collect();
        let items = parse_list(&share);
        assert_eq!(items[0].kind, "network");
        assert!(items[0].name.starts_with("\\\\TEST1-PC\\Share_1"));
        let mut chain = vec![ShellItem {
            kind: "root",
            name: "Network".into(),
            ..Default::default()
        }];
        chain.push(ShellItem {
            kind: "network",
            name: "TEST1-PC".into(),
            ..Default::default()
        });
        chain.extend(items);
        assert!(path_of(&chain).starts_with("\\\\TEST1-PC\\Share_1"));

        // A compressed folder's entry: FF FF 00 00, name length, path length,
        // the name, the path (UTF-16).
        let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let mut body = vec![0x7E, 0x00];
        body.extend([0u8; 30]);
        body.extend([0xFF, 0xFF, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0]);
        body.extend(utf16("2017\0"));
        body.extend(utf16("uploads/\0"));
        let items = parse_list(&item(body));
        assert_eq!(items[0].name, "2017");
        assert_eq!(items[0].kind, "folder");
    }

    #[test]
    fn a_removable_drive_item_gives_its_letter() {
        // Windows 8+: a 0x1F item of 85 bytes with `F:\` inside, no GUID.
        let mut b = vec![0x1F, 0x00, 0x2F, 0x00, 0x10, 0xB7, 0xA6, 0xF5, 0x19, 0x00];
        b.extend(b"F:\\");
        b.resize(83, 0);
        let items = parse_list(&item(b));
        assert_eq!((items[0].kind, items[0].name.as_str()), ("volume", "F:\\"));
    }

    #[test]
    fn unknown_guids_and_classes_are_kept_not_dropped() {
        let mut b = vec![0x1F, 0x00];
        b.extend([0x11; 16]);
        let mut list = item(b);
        list.extend(item(vec![0x99, 0, 0, 0]));
        let items = parse_list(&list);
        assert!(items[0].name.starts_with('{') && items[0].name.ends_with('}'));
        assert_eq!(items[1].kind, "other");
    }

    #[test]
    fn damaged_lists_never_panic() {
        let mut list = root_this_pc();
        list.extend(drive("D:\\"));
        list.extend(folder("A", "Alpha"));
        list.extend([0, 0]);
        for n in 0..list.len() {
            let _ = parse_list(&list[..n]);
        }
        let mut x = 7u32;
        for _ in 0..500 {
            let mut bad = list.clone();
            for _ in 0..4 {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let i = x as usize % bad.len();
                bad[i] = (x >> 24) as u8;
            }
            let _ = parse_list(&bad);
        }
    }
}
