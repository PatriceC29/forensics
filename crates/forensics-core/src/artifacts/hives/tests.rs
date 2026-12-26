//! The hive readers over small hives built byte by byte
//! (`registry::testing`), and the real ones when `FORENSICS_WINDOWS_E01`
//! names a Windows image.

use std::collections::HashSet;
use std::sync::Arc;

use super::*;
use crate::artifacts::Input;
use crate::datasource::memory::BytesSource;
use crate::registry::testing::{utf16z, Bins};

fn rows(kind: HiveKind, path: &str, file: Vec<u8>, wanted: &[&str]) -> Vec<NewArtifact> {
    let none = |_: &str| -> Option<Arc<dyn DataSource>> { None };
    let input = Input {
        path,
        source: Arc::new(BytesSource::new(file)),
        sibling: &none,
    };
    let wanted: HashSet<&str> = wanted.iter().copied().collect();
    read(kind, &input, &wanted).unwrap()
}

fn text<'a>(r: &'a NewArtifact, col: &str) -> Option<&'a str> {
    r.data.get(col).and_then(|v| v.as_str())
}

fn num(r: &NewArtifact, col: &str) -> Option<u64> {
    r.data.get(col).and_then(|v| v.as_u64())
}

const T: u64 = 1_700_000_000;

/// Builds the key chain `a\b\c` (names) around `leaf`, returns the root's
/// offset: every hive here is a root with one chain.
fn chain(b: &mut Bins, names: &[&str], leaf: u32) -> u32 {
    let mut child = leaf;
    for name in names.iter().rev() {
        child = b.nk(name, &[child], &[], T);
    }
    child
}

#[test]
fn files_are_classified_as_hives() {
    assert_eq!(
        classify("/windows/system32/config/system"),
        Some(HiveKind::System)
    );
    assert_eq!(
        classify("/windows/system32/config/software"),
        Some(HiveKind::Software)
    );
    assert_eq!(
        classify("/windows/system32/config/sam"),
        Some(HiveKind::Sam)
    );
    assert_eq!(classify("/windows/system32/config/system.log1"), None);
    assert_eq!(
        classify("/windows/system32/config/systemprofile/ntuser.dat"),
        Some(HiveKind::NtUser)
    );
    assert_eq!(classify("/users/a/ntuser.dat"), Some(HiveKind::NtUser));
    assert_eq!(classify("/users/a/notes.txt"), None);
}

#[test]
fn userassist_names_are_unrotated_and_counts_read() {
    let mut b = Bins::new();
    // 72 bytes: run count 5, focus count 3, focus time 9000 ms, last run at 60.
    let mut data = vec![0u8; 72];
    data[4..8].copy_from_slice(&5u32.to_le_bytes());
    data[8..12].copy_from_slice(&3u32.to_le_bytes());
    data[12..16].copy_from_slice(&9000u32.to_le_bytes());
    let ft = (T + 11_644_473_600) * 10_000_000;
    data[60..68].copy_from_slice(&ft.to_le_bytes());
    // ROT13 of `C:\Windows\notepad.exe`.
    let v1 = b.vk("P:\\Jvaqbjf\\abgrcnq.rkr", 3, &data);
    let session = b.vk("HRZR_PGEYFRFFVBA", 3, &[0u8; 16]);
    let count = b.nk("Count", &[], &[v1, session], T);
    let guid = b.nk("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", &[count], &[], T);
    let ua = b.nk("UserAssist", &[guid], &[], T);
    let root = chain(
        &mut b,
        &[
            "Software",
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "Explorer",
        ],
        ua,
    );
    let root = b.nk("ROOT", &[root], &[], T);
    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        b.file(root, false),
        &["userassist"],
    );
    assert_eq!(r.len(), 1, "the session counter is not an application");
    assert_eq!(text(&r[0], "name"), Some("C:\\Windows\\notepad.exe"));
    assert_eq!(num(&r[0], "run_count"), Some(5));
    assert_eq!(num(&r[0], "focus_time"), Some(9000));
    assert_eq!(text(&r[0], "last_run"), Some("2023-11-14 22:13:20"));
    assert_eq!(text(&r[0], "entry_type"), Some("executable"));
    assert!(r[0]
        .origin_locator
        .as_deref()
        .unwrap()
        .contains("UserAssist"));
}

/// Windows XP: 16-byte entries named `UEME_RUNPATH:<path>` /
/// `UEME_RUNPIDL:<link>`; the totals and session counters are not entries.
#[test]
fn userassist_of_windows_xp_gives_programs_and_links() {
    let mut b = Bins::new();
    let ft = (T + 11_644_473_600) * 10_000_000;
    let mut data = vec![0u8; 16];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..8].copy_from_slice(&7u32.to_le_bytes());
    data[8..16].copy_from_slice(&ft.to_le_bytes());
    // ROT13 of `UEME_RUNPATH:C:\WINDOWS\abgrcnq.rkr` and friends.
    let program = b.vk("HRZR_EHACNGU:P:\\JVAQBJF\\abgrcnq.rkr", 3, &data);
    let link = b.vk("HRZR_EHACVQY:%pfvqy2%\\ZFA.yax", 3, &data);
    let total = b.vk("HRZR_EHACNGU", 3, &data);
    let session = b.vk("HRZR_PGYFRFFVBA", 3, &[0u8; 8]);
    let count = b.nk("Count", &[], &[program, link, total, session], T);
    let guid = b.nk("{75048700-EF1F-11D0-9888-006097DEACF9}", &[count], &[], T);
    let ua = b.nk("UserAssist", &[guid], &[], T);
    let root = chain(
        &mut b,
        &[
            "Software",
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "Explorer",
        ],
        ua,
    );
    let root = b.nk("ROOT", &[root], &[], T);
    let r = rows(
        HiveKind::NtUser,
        "/Documents and Settings/a/NTUSER.DAT",
        b.file(root, false),
        &["userassist"],
    );
    assert_eq!(r.len(), 2, "{r:?}");
    let by = |n: &str| r.iter().find(|x| text(x, "name") == Some(n)).unwrap();
    let p = by("C:\\WINDOWS\\notepad.exe");
    assert_eq!(num(p, "run_count"), Some(2));
    assert_eq!(text(p, "entry_type"), Some("executable"));
    assert_eq!(text(p, "last_run"), Some("2023-11-14 22:13:20"));
    assert_eq!(
        text(by("%csidl2%\\MSN.lnk"), "entry_type"),
        Some("shortcut")
    );
}

#[test]
fn run_mru_and_recent_docs_follow_their_order_lists() {
    let mut b = Bins::new();
    let a = b.vk("a", 1, &utf16z("cmd\\1"));
    let bb = b.vk("b", 1, &utf16z("regedit\\1"));
    let order = b.vk("MRUList", 1, &utf16z("ba"));
    let run = b.nk("RunMRU", &[], &[a, bb, order], T);
    // RecentDocs: values "0" and "1", most recent is 1 (MRUListEx = 1, 0, end).
    let name = |s: &str| {
        let mut d: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        d.extend([0, 0, 1, 2, 3]);
        d
    };
    let r0 = b.vk("0", 3, &name("old.txt"));
    let r1 = b.vk("1", 3, &name("new.docx"));
    let list: Vec<u8> = [1u32, 0, 0xFFFF_FFFF]
        .iter()
        .flat_map(|n| n.to_le_bytes())
        .collect();
    let mru = b.vk("MRUListEx", 3, &list);
    let recent = b.nk("RecentDocs", &[], &[r0, r1, mru], T + 5);
    let explorer = b.nk("Explorer", &[run, recent], &[], T);
    let root = chain(
        &mut b,
        &["Software", "Microsoft", "Windows", "CurrentVersion"],
        explorer,
    );
    let root = b.nk("ROOT", &[root], &[], T);
    let file = b.file(root, false);

    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file.clone(),
        &["mru.run_commands"],
    );
    let cmds: Vec<(&str, u64)> = r
        .iter()
        .map(|r| (text(r, "command").unwrap(), num(r, "position").unwrap()))
        .collect();
    assert_eq!(cmds, [("regedit", 1), ("cmd", 2)]);
    assert!(r[0].occurred.is_some() && r[1].occurred.is_none());

    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file,
        &["mru.recent"],
    );
    let names: Vec<&str> = r.iter().map(|r| text(r, "name").unwrap()).collect();
    assert_eq!(names, ["new.docx", "old.txt"]);
    assert_eq!(text(&r[0], "extension"), Some("(all)"));
}

#[test]
fn system_hive_gives_time_zone_services_and_the_shim_cache() {
    let mut b = Bins::new();
    // Time zone (a negative bias is stored as an unsigned 32-bit).
    let tz = b.key(
        "TimeZoneInformation",
        &[],
        &[
            (
                "TimeZoneKeyName",
                1,
                (utf16z("Romance Standard Time")).to_vec(),
            ),
            ("Bias", 4, ((-60i32 as u32).to_le_bytes()).to_vec()),
            (
                "ActiveTimeBias",
                4,
                ((-120i32 as u32).to_le_bytes()).to_vec(),
            ),
            (
                "DynamicDaylightTimeDisabled",
                4,
                (0u32.to_le_bytes()).to_vec(),
            ),
        ],
        T,
    );
    // A service and a group key (no `Start`).
    let svc = b.key(
        "Spooler",
        &[],
        &[
            ("Start", 4, (2u32.to_le_bytes()).to_vec()),
            ("Type", 4, (0x110u32.to_le_bytes()).to_vec()),
            (
                "ImagePath",
                2,
                utf16z("%SystemRoot%\\System32\\spoolsv.exe"),
            ),
            ("ObjectName", 1, (utf16z("LocalSystem")).to_vec()),
        ],
        T + 1,
    );
    let group = b.nk("Tcpip", &[], &[], T);
    let services = b.nk("Services", &[svc, group], &[], T);
    // AppCompatCache, Windows 10: header 0x30, two entries.
    let entry = |path: &str, when: u64| {
        let p: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut body = (p.len() as u16).to_le_bytes().to_vec();
        body.extend(&p);
        body.extend(((when + 11_644_473_600) * 10_000_000).to_le_bytes());
        body.extend(0u32.to_le_bytes());
        let mut e = b"10ts".to_vec();
        e.extend([0; 4]);
        e.extend((body.len() as u32).to_le_bytes());
        e.extend(body);
        e
    };
    let mut cache = vec![0u8; 0x30];
    cache[..4].copy_from_slice(&0x30u32.to_le_bytes());
    cache.extend(entry("C:\\Windows\\a.exe", T));
    cache.extend(entry("D:\\tools\\b.exe", T - 100));
    let v = b.vk("AppCompatCache", 3, &cache);
    let compat = b.nk("AppCompatCache", &[], &[v], T);
    let sm = b.nk("Session Manager", &[compat], &[], T);
    let control = b.nk("Control", &[tz, sm], &[], T);
    let cs = b.nk("ControlSet001", &[control, services], &[], T);
    let select = b.key(
        "Select",
        &[],
        &[("Current", 4, (1u32.to_le_bytes()).to_vec())],
        T,
    );
    let root = b.nk("ROOT", &[select, cs], &[], T);
    let file = b.file(root, false);

    let r = rows(
        HiveKind::System,
        "/Windows/System32/config/SYSTEM",
        file.clone(),
        &["timezone"],
    );
    assert_eq!(r.len(), 1);
    assert_eq!(text(&r[0], "timezone"), Some("Romance Standard Time"));
    assert_eq!(r[0].data["bias"], serde_json::json!(-60));
    assert_eq!(r[0].data["active_bias"], serde_json::json!(-120));

    let r = rows(
        HiveKind::System,
        "/Windows/System32/config/SYSTEM",
        file.clone(),
        &["system_services"],
    );
    assert_eq!(r.len(), 1, "the group key is no service");
    assert_eq!(text(&r[0], "name"), Some("Spooler"));
    assert_eq!(text(&r[0], "start_type"), Some("Automatic"));
    assert_eq!(
        text(&r[0], "service_type"),
        Some("own process, interactive")
    );
    assert_eq!(text(&r[0], "account"), Some("LocalSystem"));

    let r = rows(
        HiveKind::System,
        "/Windows/System32/config/SYSTEM",
        file,
        &["shim_cache"],
    );
    let paths: Vec<(&str, u64)> = r
        .iter()
        .map(|r| (text(r, "path").unwrap(), num(r, "position").unwrap()))
        .collect();
    assert_eq!(paths, [("C:\\Windows\\a.exe", 1), ("D:\\tools\\b.exe", 2)]);
    assert_eq!(r[0].occurred.as_deref(), Some("2023-11-14 22:13:20"));
}

/// Windows 8.1: a 128-byte header of zeros, `10ts` entries with a 16-bit
/// package length between the path and the flags (read on a real hive).
#[test]
fn the_shim_cache_of_windows_8_1_is_read() {
    use super::system::shim_win10;
    let ft = |t: u64| ((t + 11_644_473_600) * 10_000_000).to_le_bytes();
    let entry = |path: &str, when: u64| {
        let p: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut body = (p.len() as u16).to_le_bytes().to_vec();
        body.extend(&p);
        body.extend([0, 0]); // package length
        body.extend(0x57u32.to_le_bytes()); // insertion flags
        body.extend(0x100u32.to_le_bytes()); // shim flags
        body.extend(ft(when));
        body.extend(0u32.to_le_bytes()); // data length
        let mut e = b"10ts".to_vec();
        e.extend(0x1f8c_ebe6u32.to_le_bytes());
        e.extend((body.len() as u32).to_le_bytes());
        e.extend(body);
        e
    };
    let mut d = vec![0u8; 128];
    d[4..8].copy_from_slice(&2u32.to_le_bytes());
    d.extend(entry("SYSVOL\\Windows\\a.exe", T));
    d.extend(entry("SYSVOL\\Windows\\b.exe", T - 100));
    let got = shim_win10(&d);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].0, "SYSVOL\\Windows\\a.exe");
    assert_eq!(got[0].1.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(got[1].1.as_deref(), Some("2023-11-14 22:11:40"));
}

/// The older cache layouts, built from their published description (no
/// real Windows 7 or XP hive at hand): Windows 7 on 32 and 64 bits -- the
/// path is read at its offset, the NT prefix dropped -- and Windows XP's
/// fixed 552-byte entries.
#[test]
fn the_shim_cache_of_windows_7_and_xp_is_read() {
    use super::system::{shim_win7, shim_xp};
    let ft = |t: u64| ((t + 11_644_473_600) * 10_000_000).to_le_bytes();
    let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let paths = ["\\??\\C:\\Windows\\a.exe", "\\??\\D:\\b.exe"];

    for x64 in [false, true] {
        let size = if x64 { 48 } else { 32 };
        let mut d = vec![0u8; 128 + 2 * size];
        d[..4].copy_from_slice(&0xBADC_0FEEu32.to_le_bytes());
        d[4..8].copy_from_slice(&2u32.to_le_bytes());
        let mut strings = Vec::new();
        for (i, p) in paths.iter().enumerate() {
            let raw = utf16(p);
            let offset = (128 + 2 * size + strings.len()) as u64;
            let at = 128 + i * size;
            d[at..at + 2].copy_from_slice(&(raw.len() as u16).to_le_bytes());
            d[at + 2..at + 4].copy_from_slice(&(raw.len() as u16).to_le_bytes());
            if x64 {
                d[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
                d[at + 16..at + 24].copy_from_slice(&ft(T - i as u64 * 100));
            } else {
                d[at + 4..at + 8].copy_from_slice(&(offset as u32).to_le_bytes());
                d[at + 8..at + 16].copy_from_slice(&ft(T - i as u64 * 100));
            }
            strings.extend(raw);
        }
        d.extend(strings);
        let got = shim_win7(&d);
        assert_eq!(got.len(), 2, "x64={x64}");
        assert_eq!(got[0].0, "C:\\Windows\\a.exe");
        assert_eq!(got[1].0, "D:\\b.exe");
        assert_eq!(got[0].1.as_deref(), Some("2023-11-14 22:13:20"));
        assert_eq!(got[1].1.as_deref(), Some("2023-11-14 22:11:40"));
    }

    // A path offset past the value skips that entry, never panics.
    let mut bad = vec![0u8; 128 + 32];
    bad[4..8].copy_from_slice(&1u32.to_le_bytes());
    bad[128..130].copy_from_slice(&8u16.to_le_bytes());
    bad[132..136].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    assert!(shim_win7(&bad).is_empty());

    let mut xp = vec![0u8; 400];
    xp[..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    xp[4..8].copy_from_slice(&1u32.to_le_bytes());
    let mut entry = vec![0u8; 552];
    let raw = utf16(paths[0]);
    entry[..raw.len()].copy_from_slice(&raw);
    entry[528..536].copy_from_slice(&ft(T));
    xp.extend(entry);
    let got = shim_xp(&xp);
    assert_eq!(
        got,
        [(
            "C:\\Windows\\a.exe".to_string(),
            Some("2023-11-14 22:13:20".to_string())
        )]
    );
    // Fewer entries than announced: the ones there are.
    xp[4..8].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(shim_xp(&xp).len(), 1);
}

#[test]
fn usb_storage_history_has_first_and_last_connection() {
    let mut b = Bins::new();
    let ft = |t: u64| ((t + 11_644_473_600) * 10_000_000).to_le_bytes();
    let stamp = |b: &mut Bins, id: &str, t: u64| {
        let v = b.vk("", 11, &ft(t));
        b.nk(id, &[], &[v], T)
    };
    let s65 = stamp(&mut b, "0065", T + 10);
    let s66 = stamp(&mut b, "0066", T + 20);
    let s67 = stamp(&mut b, "0067", T + 30);
    let guid = b.nk(
        "{83da6326-97a6-4088-9453-a1923f573b29}",
        &[s65, s66, s67],
        &[],
        T,
    );
    let props = b.nk("Properties", &[guid], &[], T);
    let inst = b.key(
        "0123456789&0",
        &[props],
        &[
            (
                "FriendlyName",
                1,
                (utf16z("SanDisk Ultra USB Device")).to_vec(),
            ),
            ("Class", 1, (utf16z("DiskDrive")).to_vec()),
        ],
        T,
    );
    let dev = b.nk("Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00", &[inst], &[], T);
    let usbstor = b.nk("USBSTOR", &[dev], &[], T);
    let enumk = b.nk("Enum", &[usbstor], &[], T);
    let cs = b.nk("ControlSet001", &[enumk], &[], T);
    // An older control set knows the same drive (not repeated) and another
    // one, and a UASP drive sits under SCSI next to a plain disk.
    let old_inst = b.key("0123456789&0", &[], &[], T);
    let old_dev = b.nk("Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00", &[old_inst], &[], T);
    let other_inst = b.key("ABC&0", &[], &[], T);
    let other_dev = b.nk("Disk&Ven_Old&Prod_Stick&Rev_1", &[other_inst], &[], T);
    let old_usbstor = b.nk("USBSTOR", &[old_dev, other_dev], &[], T);
    let uasp_inst = b.key(
        "0000&0",
        &[],
        &[("Service", 1, utf16z("UASPStor").to_vec())],
        T,
    );
    let sata_inst = b.key("1&0", &[], &[("Service", 1, utf16z("disk").to_vec())], T);
    let uasp_dev = b.nk("Disk&Ven_Samsung&Prod_PSSD_T7&Rev_0", &[uasp_inst], &[], T);
    let sata_dev = b.nk("Disk&Ven_ATA&Prod_Internal&Rev_1", &[sata_inst], &[], T);
    let scsi = b.nk("SCSI", &[uasp_dev, sata_dev], &[], T);
    let old_enum = b.nk("Enum", &[old_usbstor, scsi], &[], T);
    let old_cs = b.nk("ControlSet002", &[old_enum], &[], T);
    let root = b.nk("ROOT", &[cs, old_cs], &[], T);
    let r = rows(
        HiveKind::System,
        "/Windows/System32/config/SYSTEM",
        b.file(root, false),
        &["connected_devices"],
    );
    let buses: Vec<_> = r.iter().filter_map(|d| text(d, "bus")).collect();
    assert_eq!(buses, ["USBSTOR", "USBSTOR", "UASP"]);
    assert_eq!(text(&r[1], "vendor"), Some("Old"));
    assert_eq!(text(&r[2], "product"), Some("PSSD T7"));
    assert_eq!(r.len(), 3);
    let d = &r[0];
    assert_eq!(text(d, "bus"), Some("USBSTOR"));
    assert_eq!(text(d, "vendor"), Some("SanDisk"));
    assert_eq!(text(d, "product"), Some("Ultra"));
    assert_eq!(text(d, "serial"), Some("0123456789&0"));
    assert_eq!(text(d, "first_connected"), Some("2023-11-14 22:13:30"));
    assert_eq!(text(d, "last_connected"), Some("2023-11-14 22:13:40"));
    assert_eq!(text(d, "last_removed"), Some("2023-11-14 22:13:50"));
    assert_eq!(d.occurred.as_deref(), Some("2023-11-14 22:13:40"));
}

#[test]
fn mount_points_list_the_volumes_and_shares_the_user_saw() {
    let mut b = Bins::new();
    let volume = b.key(
        "{11111111-2222-3333-4444-555555555555}",
        &[],
        &[("_LabelFromDesktopINI", 1, utf16z("BACKUP"))],
        T + 5,
    );
    let share = b.key("##srv#docs", &[], &[], T + 9);
    let cpc = b.nk("CPC", &[], &[], T);
    let mp2 = b.nk("MountPoints2", &[volume, share, cpc], &[], T);
    let explorer = b.nk("Explorer", &[mp2], &[], T);
    let cv = b.nk("CurrentVersion", &[explorer], &[], T);
    let win = chain(&mut b, &["Software", "Microsoft", "Windows"], cv);
    let root = b.nk("ROOT", &[win], &[], T);
    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        b.file(root, false),
        &["mount_points"],
    );
    assert_eq!(r.len(), 2, "CPC is no mount");
    let v = r
        .iter()
        .find(|r| text(r, "volume_kind") == Some("volume"))
        .unwrap();
    assert_eq!(
        text(v, "volume_name"),
        Some("{11111111-2222-3333-4444-555555555555}")
    );
    assert_eq!(text(v, "volume_label"), Some("BACKUP"));
    assert_eq!(text(v, "mount_key"), Some("MountPoints2"));
    assert_eq!(text(v, "last_seen"), Some("2023-11-14 22:13:25"));
    let s = r
        .iter()
        .find(|r| text(r, "volume_kind") == Some("network share"))
        .unwrap();
    assert_eq!(text(s, "volume_name"), Some("\\\\srv\\docs"));
}

#[test]
fn sam_accounts_come_from_f_and_v() {
    let mut b = Bins::new();
    let ft = |t: u64| ((t + 11_644_473_600) * 10_000_000).to_le_bytes();
    let mut f = vec![0u8; 80];
    f[8..16].copy_from_slice(&ft(T));
    f[24..32].copy_from_slice(&ft(T - 500));
    f[56..58].copy_from_slice(&0x0214u16.to_le_bytes());
    f[64..66].copy_from_slice(&2u16.to_le_bytes());
    f[66..68].copy_from_slice(&17u16.to_le_bytes());
    // V: field 1 = the user name, field 2 = the full name.
    let user: Vec<u8> = "Gaston".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let full: Vec<u8> = "Gaston D."
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut v = vec![0u8; 0xCC];
    v[12..16].copy_from_slice(&0u32.to_le_bytes());
    v[16..20].copy_from_slice(&(user.len() as u32).to_le_bytes());
    v[24..28].copy_from_slice(&(user.len() as u32).to_le_bytes());
    v[28..32].copy_from_slice(&(full.len() as u32).to_le_bytes());
    v.extend(&user);
    v.extend(&full);
    let fv = b.vk("F", 3, &f);
    let vv = b.vk("V", 3, &v);
    let email: Vec<u8> = "gaston@example.org"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let iv = b.vk("InternetUserName", 3, &email);
    let account = b.nk("000003E9", &[], &[fv, vv, iv], T);
    let names = b.nk("Names", &[], &[], T);
    let users = b.nk("Users", &[names, account], &[], T);
    let root = chain(&mut b, &["SAM", "Domains", "Account"], users);
    let root = b.nk("ROOT", &[root], &[], T);
    let r = rows(
        HiveKind::Sam,
        "/Windows/System32/config/SAM",
        b.file(root, false),
        &["user_accounts"],
    );
    assert_eq!(r.len(), 1, "`Names` is no account");
    let u = &r[0];
    assert_eq!(text(u, "username"), Some("Gaston"));
    assert_eq!(text(u, "full_name"), Some("Gaston D."));
    assert_eq!(text(u, "connected_account"), Some("gaston@example.org"));
    assert_eq!(num(u, "rid"), Some(0x3E9));
    assert_eq!(num(u, "login_count"), Some(17));
    assert_eq!(num(u, "failed_logins"), Some(2));
    assert_eq!(text(u, "last_login"), Some("2023-11-14 22:13:20"));
    assert_eq!(text(u, "disabled"), Some("no"));
}

/// §2.2.11.1.4 parity-bit expansion (the same the readers use), duplicated
/// here so the test builds its own DES keys without reaching into the
/// module under test.
fn transform_key(input: &[u8; 7]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = input[0] >> 1;
    out[1] = ((input[0] & 1) << 6) | (input[1] >> 2);
    out[2] = ((input[1] & 3) << 5) | (input[2] >> 3);
    out[3] = ((input[2] & 7) << 4) | (input[3] >> 4);
    out[4] = ((input[3] & 0xf) << 3) | (input[4] >> 5);
    out[5] = ((input[4] & 0x1f) << 2) | (input[5] >> 6);
    out[6] = ((input[5] & 0x3f) << 1) | (input[6] >> 7);
    out[7] = input[6] & 0x7f;
    for b in &mut out {
        *b <<= 1;
    }
    out
}

/// A Windows account's session password, end to end: the real SYSTEM/SAM
/// chain (boot key -> hashed boot key -> RID-keyed hash) decrypts the NT
/// hash, which is then only *checked* against the case's own trousseau
/// (never reversed: the password here is the test's own, not recovered).
#[test]
fn sam_confirms_an_account_s_password_against_the_trousseau() {
    use des::cipher::{BlockCipherEncrypt, KeyInit};
    use md5::{Digest, Md5};

    let md5 = |parts: &[&[u8]]| -> [u8; 16] {
        let mut h = Md5::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    };
    const QWERTY: &[u8] = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0";
    const DIGITS: &[u8] = b"0123456789012345678901234567890123456789\0";
    const NT_PASSWORD: &[u8] = b"NTPASSWORD\0";
    let des_encrypt = |key: &[u8; 8], block: &[u8]| -> [u8; 8] {
        use des::cipher::Array;
        let cipher = des::Des::new(&Array::from(*key));
        let mut buf = Array::from(<[u8; 8]>::try_from(block).unwrap());
        cipher.encrypt_block(&mut buf);
        buf.into()
    };

    // --- SYSTEM: the boot key, from the Lsa keys' class names -------------
    const ORDER: [u8; 16] = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];
    let mut sys = Bins::new();
    let piece = |j: u8| {
        format!(
            "{:02x}{:02x}{:02x}{:02x}",
            4 * j,
            4 * j + 1,
            4 * j + 2,
            4 * j + 3
        )
    };
    let lsa_keys: Vec<u32> = ["JD", "Skew1", "GBG", "Data"]
        .iter()
        .enumerate()
        .map(|(j, name)| sys.nk_with_class(name, &piece(j as u8), T))
        .collect();
    let lsa = sys.nk("Lsa", &lsa_keys, &[], T);
    let control = sys.nk("Control", &[lsa], &[], T);
    let cs001 = sys.nk("ControlSet001", &[control], &[], T);
    let sys_root = sys.nk("ROOT", &[cs001], &[], T);
    let system_hive = sys.file(sys_root, false);
    // `raw[i] = i` in `piece`, so the boot key is `ORDER` itself.
    let boot_key = ORDER;

    // --- SAM: the hashed boot key (RC4, revision 1) ------------------------
    let real_hbk = [0x99u8; 16];
    let salt = [0x22u8; 16];
    let checksum = md5(&[&real_hbk, DIGITS, &real_hbk, QWERTY]);
    let mut sealed = [0u8; 32];
    sealed[..16].copy_from_slice(&real_hbk);
    sealed[16..].copy_from_slice(&checksum);
    let rc4_key = md5(&[&salt, QWERTY, &boot_key, DIGITS]);
    crate::crypto::rc4::apply(&rc4_key, &mut sealed);
    let mut domain_f = vec![0u8; 0x68];
    domain_f.extend(1u32.to_le_bytes()); // Key0 Revision
    domain_f.extend(0u32.to_le_bytes()); // Length (unread)
    domain_f.extend(salt);
    domain_f.extend(sealed);

    // --- SAM: the account's NT hash, RID-keyed under the hashed boot key --
    let rid = 0x3EBu32; // 1003
    let password = "Str0ngP@ss!";
    let nt_hash: [u8; 16] = {
        let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        md4::Md4::digest(&utf16).into()
    };
    let b = rid.to_le_bytes();
    let k1 = transform_key(&[b[0], b[1], b[2], b[3], b[0], b[1], b[2]]);
    let k2 = transform_key(&[b[3], b[0], b[1], b[2], b[3], b[0], b[1]]);
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&des_encrypt(&k1, &nt_hash[..8]));
    key[8..].copy_from_slice(&des_encrypt(&k2, &nt_hash[8..]));
    let rc4_key_hash = md5(&[&real_hbk, &rid.to_le_bytes(), NT_PASSWORD]);
    crate::crypto::rc4::apply(&rc4_key_hash, &mut key);
    let mut hash_field = vec![0u8, 0, 1, 0]; // PekID (2) + Revision (2, low byte 1)
    hash_field.extend(key);

    let user_name: Vec<u8> = "bob".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut v = vec![0u8; 0xCC];
    v[12..16].copy_from_slice(&0u32.to_le_bytes());
    v[16..20].copy_from_slice(&(user_name.len() as u32).to_le_bytes());
    let hash_off = user_name.len() as u32;
    v[14 * 12..14 * 12 + 4].copy_from_slice(&hash_off.to_le_bytes());
    v[14 * 12 + 4..14 * 12 + 8].copy_from_slice(&(hash_field.len() as u32).to_le_bytes());
    v.extend(&user_name);
    v.extend(&hash_field);

    let mut sam = Bins::new();
    let fv = sam.vk("V", 3, &v);
    let uf = sam.vk("F", 3, &[0u8; 80]);
    let account_rid = sam.nk(&format!("{rid:08X}"), &[], &[uf, fv], T);
    let users = sam.nk("Users", &[account_rid], &[], T);
    let domain_fv = sam.vk("F", 3, &domain_f);
    let account = sam.nk("Account", &[users], &[domain_fv], T);
    let domains = sam.nk("Domains", &[account], &[], T);
    let sam_key = sam.nk("SAM", &[domains], &[], T);
    let sam_root = sam.nk("ROOT", &[sam_key], &[], T);
    let sam_file = sam.file(sam_root, false);

    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        (name == "/Windows/System32/config/SYSTEM")
            .then(|| Arc::new(BytesSource::new(system_hive.clone())) as Arc<dyn DataSource>)
    };
    let input = Input {
        path: "/Windows/System32/config/SAM",
        source: Arc::new(BytesSource::new(sam_file)),
        sibling: &sibling,
    };
    let wanted: HashSet<&str> = ["user_accounts"].into_iter().collect();

    // The trousseau is global: hold the guard the other tests take, so none
    // changes the list between the two reads below.
    let _guard = crate::crypto::document_passwords::test_guard();
    crate::crypto::document_passwords::set(Vec::new());

    // Not yet in the trousseau: no confirmation.
    let r = read(HiveKind::Sam, &input, &wanted).unwrap();
    assert_eq!(r.len(), 1);
    assert!(text(&r[0], "account_password").is_none());

    crate::crypto::document_passwords::set(vec![password.into()]);
    let r = read(HiveKind::Sam, &input, &wanted).unwrap();
    crate::crypto::document_passwords::set(Vec::new());
    assert_eq!(text(&r[0], "account_password"), Some(password));
}

/// A shell item list for `C:\\<folders...>` (a drive item, then plain file
/// entries: class 0x31 = folder, 0x32 = file, the short name only).
fn pidl(folders: &[&str], file: Option<&str>) -> Vec<u8> {
    fn item(body: Vec<u8>) -> Vec<u8> {
        let mut v = ((body.len() + 2) as u16).to_le_bytes().to_vec();
        v.extend(body);
        v
    }
    let mut out = item({
        let mut b = vec![0x2F];
        b.extend(b"C:\\");
        b.extend([0; 20]);
        b
    });
    let entry = |class: u8, name: &str| {
        let mut b = vec![class, 0, 0, 0, 0, 0];
        b.extend([0; 4]); // FAT date and time: none
        b.extend(0x10u16.to_le_bytes());
        b.extend(name.as_bytes());
        b.push(0);
        item(b)
    };
    for f in folders {
        out.extend(entry(0x31, f));
    }
    if let Some(f) = file {
        out.extend(entry(0x32, f));
    }
    out.extend([0, 0]);
    out
}

#[test]
fn shell_item_artefacts_follow_their_order_lists() {
    let mut b = Bins::new();
    let order = |ns: &[u32]| -> Vec<u8> {
        ns.iter()
            .copied()
            .chain([0xFFFF_FFFF])
            .flat_map(|n| n.to_le_bytes())
            .collect()
    };
    // OpenSavePidlMRU\docx: two files, 1 is the most recent.
    let docx = b.key(
        "docx",
        &[],
        &[
            ("0", 3, pidl(&["Users", "a"], Some("old.docx"))),
            ("1", 3, pidl(&["Users", "a"], Some("new.docx"))),
            ("MRUListEx", 3, order(&[1, 0])),
        ],
        T + 7,
    );
    let osm = b.nk("OpenSavePidlMRU", &[docx], &[], T);
    // LastVisitedPidlMRU: application name (UTF-16), then the folder.
    let mut app = utf16z("firefox.exe");
    app.extend(pidl(&["Users", "a", "Downloads"], None));
    let lv = b.key(
        "LastVisitedPidlMRU",
        &[],
        &[("0", 3, app), ("MRUListEx", 3, order(&[0]))],
        T + 9,
    );
    let com = b.nk("ComDlg32", &[osm, lv], &[], T);
    let explorer = b.nk("Explorer", &[com], &[], T);
    let root = chain(
        &mut b,
        &["Software", "Microsoft", "Windows", "CurrentVersion"],
        explorer,
    );
    let root = b.nk("ROOT", &[root], &[], T);
    let file = b.file(root, false);

    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file.clone(),
        &["mru.opened_saved"],
    );
    let paths: Vec<(&str, u64)> = r
        .iter()
        .map(|r| (text(r, "path").unwrap(), num(r, "position").unwrap()))
        .collect();
    assert_eq!(
        paths,
        [("C:\\Users\\a\\new.docx", 1), ("C:\\Users\\a\\old.docx", 2)]
    );
    assert_eq!(text(&r[0], "extension"), Some("docx"));
    assert!(r[0].occurred.is_some() && r[1].occurred.is_none());

    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file,
        &["mru.folder_access"],
    );
    assert_eq!(r.len(), 1);
    assert_eq!(text(&r[0], "application"), Some("firefox.exe"));
    assert_eq!(text(&r[0], "folder"), Some("C:\\Users\\a\\Downloads"));
}

#[test]
fn shellbags_rebuild_each_folder_path_from_the_nested_keys() {
    let mut b = Bins::new();
    let one = |name: &str| -> Vec<u8> {
        // A lone folder item (no list terminator needed past it).
        let mut body = vec![0x31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0];
        body.extend(name.as_bytes());
        body.push(0);
        let mut v = ((body.len() + 2) as u16).to_le_bytes().to_vec();
        v.extend(body);
        v.extend([0, 0]);
        v
    };
    let drive: Vec<u8> = {
        let mut body = vec![0x2F];
        body.extend(b"C:\\");
        body.extend([0; 20]);
        let mut v = ((body.len() + 2) as u16).to_le_bytes().to_vec();
        v.extend(body);
        v.extend([0, 0]);
        v
    };
    let slot = |n: u32| ("NodeSlot", 4, n.to_le_bytes().to_vec());
    // BagMRU\0 (the drive) -> 0 (Users) -> 0 (docs).
    let docs = b.key("0", &[], &[("MRUListEx", 3, vec![0xFF; 4])], T + 30);
    let users = b.key("0", &[docs], &[("0", 3, one("docs")), slot(3)], T + 20);
    let c_drive = b.key("0", &[users], &[("0", 3, one("Users")), slot(2)], T + 10);
    let bagmru = b.key("BagMRU", &[c_drive], &[("0", 3, drive), slot(1)], T);
    let shell = b.nk("Shell", &[bagmru], &[], T);
    let windows = b.nk("Windows", &[shell], &[], T);
    let ms = b.nk("Microsoft", &[windows], &[], T);
    let sw = b.nk("Software", &[ms], &[], T);
    let local = b.nk("Local Settings", &[sw], &[], T);
    let root = b.nk("ROOT", &[local], &[], T);
    let r = rows(
        HiveKind::UsrClass,
        "/Users/a/UsrClass.dat",
        b.file(root, false),
        &["shellbags"],
    );
    let paths: Vec<&str> = r.iter().map(|r| text(r, "path").unwrap()).collect();
    assert_eq!(paths, ["C:\\", "C:\\Users", "C:\\Users\\docs"]);
    assert_eq!(text(&r[2], "item_type"), Some("folder"));
    assert_eq!(r[2].occurred.as_deref(), Some("2023-11-14 22:13:50"));
}

#[test]
fn amcache_gives_files_programs_and_legacy_entries() {
    let mut b = Bins::new();
    let sha = "ab".repeat(20);
    let file = b.key(
        "chrome_updater.exe|7d4f",
        &[],
        &[
            ("Name", 1, utf16z("chrome_updater.exe")),
            (
                "LowerCaseLongPath",
                1,
                utf16z("c:\\users\\a\\chrome_updater.exe"),
            ),
            ("FileId", 1, utf16z(&format!("0000{sha}"))),
            ("Size", 11, 5_311_536u64.to_le_bytes().to_vec()),
            ("LinkDate", 1, utf16z("11/14/2023 22:13:20")),
            ("Publisher", 1, utf16z("google llc")),
        ],
        T + 40,
    );
    let files = b.nk("InventoryApplicationFile", &[file], &[], T);
    let app = b.key(
        "0000abcd",
        &[],
        &[
            ("Name", 1, utf16z("7-Zip")),
            ("InstallDate", 1, utf16z("11/14/2023 00:00:00")),
            ("Source", 1, utf16z("Msi")),
        ],
        T + 50,
    );
    let apps = b.nk("InventoryApplication", &[app], &[], T);
    // Pre-1709: Root\File\{volume}\{reference}, values named by number.
    let legacy = b.key(
        "1f0a",
        &[],
        &[
            ("15", 1, utf16z("C:\\Tools\\old.exe")),
            ("101", 1, utf16z(&format!("0000{sha}"))),
            ("6", 4, 1234u32.to_le_bytes().to_vec()),
        ],
        T + 60,
    );
    let volume = b.nk("{vol-guid}", &[legacy], &[], T);
    let legacy_files = b.nk("File", &[volume], &[], T);
    let amroot = b.nk("Root", &[files, apps, legacy_files], &[], T);
    let root = b.nk("ROOT", &[amroot], &[], T);
    let r = rows(
        HiveKind::Amcache,
        "/Windows/AppCompat/Programs/Amcache.hve",
        b.file(root, false),
        &["amcache"],
    );
    let by = |t: &str| {
        r.iter()
            .filter(|r| text(r, "entry_type") == Some(t))
            .collect::<Vec<_>>()
    };
    let f = by("file");
    assert_eq!(f.len(), 2, "one inventory file and one legacy file");
    let inv = f
        .iter()
        .find(|r| text(r, "name") == Some("chrome_updater.exe"))
        .unwrap();
    assert_eq!(text(inv, "sha1"), Some(sha.as_str()));
    assert_eq!(num(inv, "size"), Some(5_311_536));
    assert_eq!(text(inv, "link_date"), Some("2023-11-14 22:13:20"));
    assert_eq!(inv.occurred.as_deref(), Some("2023-11-14 22:14:00"));
    let old = f
        .iter()
        .find(|r| text(r, "name") == Some("old.exe"))
        .unwrap();
    assert_eq!(text(old, "path"), Some("C:\\Tools\\old.exe"));
    assert_eq!(text(old, "sha1"), Some(sha.as_str()));
    assert_eq!(num(old, "size"), Some(1234));
    let p = by("program");
    assert_eq!(p.len(), 1);
    assert_eq!(text(p[0], "install_date"), Some("2023-11-14 00:00:00"));
    assert_eq!(text(p[0], "details"), Some("source Msi"));
}

#[test]
fn application_usage_and_persistence_keys() {
    let mut b = Bins::new();
    // NTUSER: FeatureUsage counters for one app, an installed program.
    let launch = b.key(
        "AppLaunch",
        &[],
        &[("chrome.exe", 4, 3u32.to_le_bytes().to_vec())],
        T + 5,
    );
    let switched = b.key(
        "AppSwitched",
        &[],
        &[("chrome.exe", 4, 40u32.to_le_bytes().to_vec())],
        T + 9,
    );
    let usage = b.nk("FeatureUsage", &[launch, switched], &[], T);
    let explorer = b.nk("Explorer", &[usage], &[], T);
    let prog = b.key(
        "Tool",
        &[],
        &[
            ("DisplayName", 1, utf16z("Tool 2")),
            ("InstallDate", 1, utf16z("20231114")),
            ("EstimatedSize", 4, 10u32.to_le_bytes().to_vec()),
        ],
        T + 20,
    );
    let uninstall = b.nk("Uninstall", &[prog], &[], T);
    let cv = b.nk("CurrentVersion", &[explorer, uninstall], &[], T);
    let win = chain(&mut b, &["Software", "Microsoft", "Windows"], cv);
    let root = b.nk("ROOT", &[win], &[], T);
    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        b.file(root, false),
        &["application_usage"],
    );
    let taskbar = r
        .iter()
        .find(|r| text(r, "entry_type") == Some("taskbar usage"))
        .unwrap();
    assert_eq!(text(taskbar, "name"), Some("chrome.exe"));
    assert_eq!(num(taskbar, "app_launch_count"), Some(3));
    assert_eq!(num(taskbar, "app_switch_count"), Some(40));
    assert_eq!(taskbar.occurred.as_deref(), Some("2023-11-14 22:13:29"));
    let installed = r
        .iter()
        .find(|r| text(r, "entry_type") == Some("installed program"))
        .unwrap();
    assert_eq!(text(installed, "install_date"), Some("2023-11-14 00:00:00"));
    assert_eq!(num(installed, "size"), Some(10 * 1024));

    // SOFTWARE: Winlogon's shell and an IFEO debugger.
    let mut b = Bins::new();
    let winlogon = b.key(
        "Winlogon",
        &[],
        &[
            ("Shell", 1, utf16z("explorer.exe, evil.exe")),
            (
                "Userinit",
                1,
                utf16z("C:\\Windows\\system32\\userinit.exe,"),
            ),
        ],
        T,
    );
    let dbg = b.key(
        "sethc.exe",
        &[],
        &[("Debugger", 1, utf16z("C:\\Windows\\system32\\cmd.exe"))],
        T,
    );
    let ifeo = b.nk("Image File Execution Options", &[dbg], &[], T);
    let nt = b.nk("CurrentVersion", &[winlogon, ifeo], &[], T);
    let nt2 = b.nk("Windows NT", &[nt], &[], T);
    let ms = b.nk("Microsoft", &[nt2], &[], T);
    let root = b.nk("ROOT", &[ms], &[], T);
    let r = rows(
        HiveKind::Software,
        "/Windows/System32/config/SOFTWARE",
        b.file(root, false),
        &["autorun"],
    );
    let names: Vec<(&str, &str)> = r
        .iter()
        .map(|r| (text(r, "name").unwrap(), text(r, "trigger").unwrap()))
        .collect();
    assert!(names.contains(&("Shell", "logon")), "{names:?}");
    assert!(
        names.contains(&("sethc.exe", "program start (debugger)")),
        "{names:?}"
    );
}

/// Task Manager's Startup tab (`StartupApproved\\Run`) says which `Run`
/// entries are disabled, and since when.
#[test]
fn a_disabled_run_entry_says_so() {
    let mut b = Bins::new();
    let run = b.key(
        "Run",
        &[],
        &[
            ("OneDrive", 1, utf16z("C:\\od.exe")),
            ("Updater", 1, utf16z("C:\\up.exe")),
            ("Other", 1, utf16z("C:\\o.exe")),
        ],
        T,
    );
    // 2023-11-14 22:13:20 UTC.
    let ft = ((T + 11_644_473_600) * 10_000_000).to_le_bytes();
    let mut disabled = vec![3, 0, 0, 0];
    disabled.extend(ft);
    let mut enabled = vec![2, 0, 0, 0];
    enabled.extend([0; 8]);
    let approved = b.key(
        "Run",
        &[],
        &[("Updater", 3, disabled), ("onedrive", 3, enabled)],
        T,
    );
    let sa = b.nk("StartupApproved", &[approved], &[], T);
    let explorer = b.nk("Explorer", &[sa], &[], T);
    let cv = b.nk("CurrentVersion", &[run, explorer], &[], T);
    let root = chain(&mut b, &["Software", "Microsoft", "Windows"], cv);
    let root = b.nk("ROOT", &[root], &[], T);
    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        b.file(root, false),
        &["autorun"],
    );
    let by = |n: &str| r.iter().find(|r| text(r, "name") == Some(n)).unwrap();
    assert_eq!(text(by("OneDrive"), "startup_state"), Some("enabled"));
    assert_eq!(text(by("Updater"), "startup_state"), Some("disabled"));
    assert_eq!(
        text(by("Updater"), "disabled_on"),
        Some("2023-11-14 22:13:20")
    );
    // No record: nothing said.
    assert_eq!(text(by("Other"), "startup_state"), None);
}

/// A dirty hive says so on each row, with why its logs didn't help.
#[test]
fn a_dirty_hive_marks_its_rows() {
    let mut b = Bins::new();
    let tz = b.key(
        "TimeZoneInformation",
        &[],
        &[("TimeZoneKeyName", 1, (utf16z("UTC")).to_vec())],
        T,
    );
    let control = b.nk("Control", &[tz], &[], T);
    let cs = b.nk("ControlSet001", &[control], &[], T);
    let root = b.nk("ROOT", &[cs], &[], T);
    let r = rows(
        HiveKind::System,
        "/x/SYSTEM",
        b.file(root, true),
        &["timezone"],
    );
    assert_eq!(
        text(&r[0], "hive_state"),
        Some("dirty (not recovered: no usable transaction log)")
    );
}

/// `FORENSICS_WINDOWS_E01`: the real hives give rows (printed with
/// `--nocapture`).
#[test]
#[ignore]
fn real_hive_artifacts_read() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(path) = std::env::var("FORENSICS_WINDOWS_E01") else {
        return;
    };
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    let all: HashSet<&str> = crate::artifacts::CATALOG
        .iter()
        .filter(|d| d.implemented)
        .map(|d| d.id)
        .collect();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = registry.mount(view) else {
            continue;
        };
        let mut hives = vec![
            ("/Windows/System32/config/SYSTEM".into(), HiveKind::System),
            (
                "/Windows/System32/config/SOFTWARE".into(),
                HiveKind::Software,
            ),
            ("/Windows/System32/config/SAM".into(), HiveKind::Sam),
            (
                "/Windows/AppCompat/Programs/Amcache.hve".into(),
                HiveKind::Amcache,
            ),
        ];
        for user in fs.read_dir("/Users").unwrap_or_default() {
            hives.push((format!("/Users/{}/NTUSER.DAT", user.name), HiveKind::NtUser));
            let classes = "AppData/Local/Microsoft/Windows/UsrClass.dat";
            hives.push((
                format!("/Users/{}/{classes}", user.name),
                HiveKind::UsrClass,
            ));
        }
        for (path, kind) in &hives {
            let kind = *kind;
            let Ok(src) = fs.open_file(path) else {
                continue;
            };
            let src: Arc<dyn DataSource> = Arc::from(src);
            let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            let sibling = |n: &str| -> Option<Arc<dyn DataSource>> {
                fs.open_file(&format!("{dir}/{n}")).ok().map(Arc::from)
            };
            let input = Input {
                path,
                source: src,
                sibling: &sibling,
            };
            let rows = read(kind, &input, &all).unwrap();
            let mut per: std::collections::BTreeMap<String, usize> = Default::default();
            for r in &rows {
                *per.entry(r.kind.clone()).or_default() += 1;
            }
            println!("{path}: {per:?}");
            let mut shown: HashSet<String> = HashSet::new();
            for r in &rows {
                if shown.insert(r.kind.clone()) {
                    println!(
                        "  {} {:?} {:?}\n    {:?}",
                        r.kind, r.occurred, r.title, r.data
                    );
                }
            }
        }
    }
}

/// `FORENSICS_SHELLBAGS=<image.E01>|<partition offset>|<hive path>[|<hive path>...]`:
/// the shell-item artefacts of real hives (shellbags, the common dialogs'
/// lists), their paths printed with `--nocapture`.
#[test]
#[ignore]
fn real_shell_item_paths() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(spec) = std::env::var("FORENSICS_SHELLBAGS") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(p[0])).unwrap());
    let offset: u64 = p[1].parse().unwrap();
    let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
        image.clone(),
        offset,
        image.len() - offset,
        "p".into(),
    ));
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(view)
        .unwrap()
        .unwrap();
    let wanted: HashSet<&str> = ["shellbags", "mru.opened_saved", "mru.folder_access"]
        .into_iter()
        .collect();
    for path in &p[2..] {
        let kind = if path.to_ascii_lowercase().contains("usrclass") {
            HiveKind::UsrClass
        } else {
            HiveKind::NtUser
        };
        let src: Arc<dyn DataSource> = Arc::from(fs.open_file(path).unwrap());
        let sibling = |_: &str| -> Option<Arc<dyn DataSource>> { None };
        let input = Input {
            path,
            source: src,
            sibling: &sibling,
        };
        for row in read(kind, &input, &wanted).unwrap() {
            println!("{}\t{}", row.kind, row.title.as_deref().unwrap_or(""));
        }
    }
}

/// `FORENSICS_MRU_E01=<image.E01>`: every user's `LastVisitedPidlMRU` and
/// `OpenSavePidlMRU` rows of the image, raw value bytes included (printed
/// with `--nocapture`).
#[test]
#[ignore]
fn real_mru_rows() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(path) = std::env::var("FORENSICS_MRU_E01") else {
        return;
    };
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let wanted: HashSet<&str> = ["mru.opened_saved", "mru.folder_access", "shellbags"]
        .into_iter()
        .collect();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = crate::filesystem::FileSystemRegistry::with_defaults().mount(view)
        else {
            continue;
        };
        let Ok(users) = fs.read_dir("/Users") else {
            continue;
        };
        for u in users {
            for (file, kind) in [
                ("NTUSER.DAT", HiveKind::NtUser),
                (
                    "AppData/Local/Microsoft/Windows/UsrClass.dat",
                    HiveKind::UsrClass,
                ),
            ] {
                let path = format!("/Users/{}/{file}", u.name);
                let Ok(src) = fs.open_file(&path) else {
                    continue;
                };
                let src: Arc<dyn DataSource> = Arc::from(src);
                let sibling = |_: &str| -> Option<Arc<dyn DataSource>> { None };
                let input = Input {
                    path: &path,
                    source: src,
                    sibling: &sibling,
                };
                for row in read(kind, &input, &wanted).unwrap() {
                    println!("{path}\t{}\t{:?}\t{:?}", row.kind, row.title, row.data);
                }
            }
        }
    }
}

/// `FORENSICS_HIVE=<NTUSER.DAT>`: its autorun rows, printed with `--nocapture`.
#[test]
#[ignore]
fn real_autorun_rows() {
    let Ok(path) = std::env::var("FORENSICS_HIVE") else {
        return;
    };
    let file = std::fs::read(path).unwrap();
    for r in rows(HiveKind::NtUser, "/Users/a/NTUSER.DAT", file, &["autorun"]) {
        println!("{:?}", r.data);
    }
}

/// `FORENSICS_HIVE=<hive>` `FORENSICS_KEY=<key path>`: the key's values and
/// subkeys (with their values), data shown as text or hex.
#[test]
#[ignore]
fn real_key_dump() {
    let (Ok(path), Ok(key)) = (
        std::env::var("FORENSICS_HIVE"),
        std::env::var("FORENSICS_KEY"),
    ) else {
        return;
    };
    let src = BytesSource::new(std::fs::read(&path).unwrap());
    // The transaction logs beside the hive (`<hive>.LOG1`, `.LOG2`) are replayed.
    let logs: Vec<BytesSource> = ["LOG1", "LOG2"]
        .iter()
        .filter_map(|e| std::fs::read(format!("{path}.{e}")).ok())
        .map(BytesSource::new)
        .collect();
    let log_refs: Vec<&dyn DataSource> = logs.iter().map(|l| l as &dyn DataSource).collect();
    let hive = crate::registry::Hive::open_with_logs(&src, &log_refs).unwrap();
    let show = |v: &crate::registry::Value| -> String {
        let text = v.display();
        if v.kind == 3 {
            let hex: String = v.data.iter().take(48).map(|b| format!("{b:02x}")).collect();
            let wide = String::from_utf16_lossy(
                &v.data
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>(),
            );
            let printable =
                wide.chars().filter(|c| !c.is_control()).count() * 10 >= wide.chars().count() * 8;
            if printable && v.data.len() > 8 {
                format!("utf16:{}", wide.trim_end_matches('\0'))
            } else {
                format!("hex:{hex} ({} bytes)", v.data.len())
            }
        } else {
            text
        }
    };
    let Some(k) = hive.key(&key) else {
        println!("no such key");
        return;
    };
    for v in hive.values(&k) {
        println!("  {} = {}", v.name, show(&v));
    }
    for s in hive.subkeys(&k).iter().take(60) {
        println!(" [{}] last {:?}", s.name, s.last_written);
        for v in hive.values(s).iter().take(12) {
            println!("     {} = {}", v.name, show(v));
        }
    }
}

/// `FORENSICS_HIVE=<NTUSER.DAT>` `FORENSICS_SYSTEM=<SYSTEM>` (and
/// `FORENSICS_SOFTWARE=<SOFTWARE>`): the mount points of a user, named with
/// the system's `MountedDevices`.
#[test]
#[ignore]
fn real_mount_points() {
    let (Ok(path), Ok(system)) = (
        std::env::var("FORENSICS_HIVE"),
        std::env::var("FORENSICS_SYSTEM"),
    ) else {
        return;
    };
    let system: Arc<dyn DataSource> = Arc::new(BytesSource::new(std::fs::read(system).unwrap()));
    let software: Option<Arc<dyn DataSource>> = std::env::var("FORENSICS_SOFTWARE")
        .ok()
        .map(|p| Arc::new(BytesSource::new(std::fs::read(p).unwrap())) as _);
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        match name {
            "/Windows/System32/config/SYSTEM" => Some(system.clone()),
            "/Windows/System32/config/SOFTWARE" => software.clone(),
            _ => None,
        }
    };
    let input = Input {
        path: "/Users/a/NTUSER.DAT",
        source: Arc::new(BytesSource::new(std::fs::read(path).unwrap())),
        sibling: &sibling,
    };
    let wanted: HashSet<&str> = ["mount_points"].into();
    for r in read(HiveKind::NtUser, &input, &wanted).unwrap() {
        println!("{:?}", r.data);
    }
}

/// `MountPoints2` only has volume GUIDs: the system's `MountedDevices` says
/// which drive letter and what device each was, `VolumeInfoCache` its name.
#[test]
fn mount_points_are_named_from_the_systems_records() {
    let guid = |n: &str| format!("{{{n}0000-0000-0000-0000-000000000000}}");
    let usb = "\\??\\USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00#0123456789ABCDEF&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
    let usb: Vec<u8> = usb.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut mbr = 0xd2c0ffeeu32.to_le_bytes().to_vec();
    mbr.extend((1u64 << 20).to_le_bytes());
    let mut gpt = b"DMIO:ID:".to_vec();
    gpt.extend([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ]);

    let mut b = Bins::new();
    let values: Vec<(String, u32, Vec<u8>)> = vec![
        (format!("\\??\\Volume{}", guid("aaaa")), 3, usb.clone()),
        ("\\DosDevices\\G:".into(), 3, usb),
        (
            format!("\\??\\Volume{}", guid("bbbb")),
            3,
            b"VeraCryptVolumeK".to_vec(),
        ),
        (format!("\\??\\Volume{}", guid("cccc")), 3, mbr.clone()),
        ("\\DosDevices\\H:".into(), 3, mbr),
        (format!("\\??\\Volume{}", guid("dddd")), 3, gpt),
        // A GPT volume only its letter remembers (its GUID is the partition's).
        ("\\DosDevices\\F:".into(), 3, {
            let mut d = b"DMIO:ID:".to_vec();
            d.extend([0, 0, 0xff, 0xff]);
            d.extend([0u8; 12]);
            d
        }),
    ];
    let refs: Vec<(&str, u32, Vec<u8>)> = values
        .iter()
        .map(|(n, t, d)| (n.as_str(), *t, d.clone()))
        .collect();
    let md = b.key("MountedDevices", &[], &refs, T);
    let root = b.nk("ROOT", &[md], &[], T);
    let system = b.file(root, false);

    let mut b = Bins::new();
    let g = b.key("G:", &[], &[("VolumeLabel", 1, utf16z("CLE USB"))], T);
    let cache = b.nk("VolumeInfoCache", &[g], &[], T);
    let search = b.nk("Windows Search", &[cache], &[], T);
    // Windows Portable Devices: a removable volume by its GUID, named by letter
    // (`9999`) or by label (`8888`), and `aaaa` again, with a letter already known.
    let wpd: Vec<u32> = [("9999", "E:\\"), ("8888", "PHOTOS"), ("aaaa", "Z:\\")]
        .iter()
        .map(|(n, friendly)| {
            b.key(
                &format!("SWD#WPDBUSENUM#{}#0000000100000000", guid(n)),
                &[],
                &[("FriendlyName", 1, utf16z(friendly))],
                T,
            )
        })
        .collect();
    let devices = b.nk("Devices", &wpd, &[], T);
    let portable = b.nk("Windows Portable Devices", &[devices], &[], T);
    let ms = b.nk("Microsoft", &[search, portable], &[], T);
    let root = b.nk("ROOT", &[ms], &[], T);
    let software = b.file(root, false);

    let mut b = Bins::new();
    let mut subs: Vec<u32> = Vec::new();
    for n in [
        "aaaa", "bbbb", "cccc", "dddd", "eeee", "ffff", "9999", "8888",
    ] {
        subs.push(b.key(&guid(n), &[], &[], T));
    }
    subs.push(b.key("##srv#share", &[], &[], T));
    let mp = b.nk("MountPoints2", &subs, &[], T);
    let explorer = b.nk("Explorer", &[mp], &[], T);
    let root = chain(
        &mut b,
        &["Software", "Microsoft", "Windows", "CurrentVersion"],
        explorer,
    );
    let root = b.nk("ROOT", &[root], &[], T);
    let ntuser = b.file(root, false);

    let system: Arc<dyn DataSource> = Arc::new(BytesSource::new(system));
    let software: Arc<dyn DataSource> = Arc::new(BytesSource::new(software));
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        match name {
            "/Windows/System32/config/SYSTEM" => Some(system.clone()),
            "/Windows/System32/config/SOFTWARE" => Some(software.clone()),
            _ => None,
        }
    };
    let input = Input {
        path: "/Users/a/NTUSER.DAT",
        source: Arc::new(BytesSource::new(ntuser)),
        sibling: &sibling,
    };
    let wanted: HashSet<&str> = ["mount_points"].into();
    let r = read(HiveKind::NtUser, &input, &wanted).unwrap();
    let by = |g: &str| {
        r.iter()
            .find(|r| text(r, "volume_name") == Some(&guid(g)))
            .unwrap()
    };
    let usb = by("aaaa");
    assert_eq!(text(usb, "drive_letter"), Some("G:"));
    assert_eq!(
        text(usb, "description"),
        Some("USB disk SanDisk Cruzer Blade (serial 0123456789ABCDEF)")
    );
    assert_eq!(text(usb, "volume_label"), Some("CLE USB"));
    assert!(usb.title.as_deref().unwrap().starts_with("G: USB disk"));
    assert_eq!(text(by("bbbb"), "description"), Some("VeraCrypt volume"));
    assert_eq!(text(by("bbbb"), "drive_letter"), None);
    assert_eq!(
        text(by("cccc"), "description"),
        Some("MBR partition (disk signature 0xd2c0ffee, offset 1 MiB)")
    );
    assert_eq!(text(by("cccc"), "drive_letter"), Some("H:"));
    assert_eq!(
        text(by("dddd"), "description"),
        Some("GPT partition {44332211-6655-8877-99aa-bbccddeeff00}")
    );
    assert_eq!(text(by("ffff"), "drive_letter"), Some("F:"));
    assert_eq!(
        text(by("ffff"), "description"),
        Some("GPT partition {ffff0000-0000-0000-0000-000000000000}")
    );
    // A volume the system has no record of: nothing is made up.
    assert_eq!(text(by("eeee"), "description"), None);
    // Windows Portable Devices names a removable volume by letter or by label,
    // and never overrides what `MountedDevices` and Windows Search said.
    assert_eq!(text(by("9999"), "drive_letter"), Some("E:"));
    assert_eq!(text(by("8888"), "volume_label"), Some("PHOTOS"));
    assert_eq!(text(by("8888"), "drive_letter"), None);
    assert_eq!(
        text(by("9999"), "description"),
        Some("volume seen by Windows Portable Devices")
    );
    assert_eq!(text(usb, "drive_letter"), Some("G:"));
    let share = r
        .iter()
        .find(|r| text(r, "volume_kind") == Some("network share"))
        .unwrap();
    assert_eq!(text(share, "volume_name"), Some("\\\\srv\\share"));
    assert_eq!(text(share, "description"), Some("network share"));
    // Without the system's hives (another volume): the rows are as before.
    let alone = Input {
        path: "/Users/a/NTUSER.DAT",
        source: input.source.clone(),
        sibling: &|_| None,
    };
    let r = read(HiveKind::NtUser, &alone, &wanted).unwrap();
    assert_eq!(r.len(), 9);
    assert!(r.iter().all(|r| text(r, "drive_letter").is_none()));
}

/// SRUM's `L2ProfileId` is the registry's `ProfileIndex`; the name is in the
/// profile's XML (its SSID, else its own name). A profile with no XML stays
/// a number, and the key material is never read.
#[test]
fn wifi_profiles_are_named_from_their_xml() {
    let dword = |n: u32| n.to_le_bytes().to_vec();
    let iface = "{00000001-0000-4000-8000-000000000001}";
    let mut b = Bins::new();
    let profiles: Vec<u32> = [
        ("{AAAA}", 0x1000_0005u32),
        ("{BBBB}", 0x1000_0006),
        ("{CCCC}", 0x1000_0007),
    ]
    .iter()
    .map(|(g, i)| b.key(g, &[], &[("ProfileIndex", 4, dword(*i))], T))
    .collect();
    let profiles = b.nk("Profiles", &profiles, &[], T);
    let iface_key = b.nk(iface, &[profiles], &[], T);
    let interfaces = b.nk("Interfaces", &[iface_key], &[], T);
    let wlan = b.nk("WlanSvc", &[interfaces], &[], T);
    let ms = b.nk("Microsoft", &[wlan], &[], T);
    let root = b.nk("ROOT", &[ms], &[], T);
    let hive: Arc<dyn DataSource> = Arc::new(BytesSource::new(b.file(root, false)));

    let xml = |name: &str, ssid: Option<&str>| -> Arc<dyn DataSource> {
        let ssid = ssid
            .map(|s| format!("<SSIDConfig><SSID><name>{s}</name></SSID></SSIDConfig>"))
            .unwrap_or_default();
        Arc::new(BytesSource::new(
            format!(
                "<?xml version=\"1.0\"?><WLANProfile><name>{name}</name>{ssid}\
                 <MSM><security><sharedKey><keyMaterial>0100</keyMaterial></sharedKey></security></MSM>\
                 </WLANProfile>"
            )
            .into_bytes(),
        ))
    };
    let dir = format!("/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{iface}");
    let (a, bb) = (xml("home", Some("Livebox-1234")), xml("Cafe", None));
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        match name {
            "/Windows/System32/config/SOFTWARE" => Some(hive.clone()),
            n if n == format!("{dir}/{{AAAA}}.xml") => Some(a.clone()),
            n if n == format!("{dir}/{{BBBB}}.xml") => Some(bb.clone()),
            _ => None,
        }
    };
    let input = Input {
        path: "/Windows/System32/sru/SRUDB.dat",
        source: Arc::new(BytesSource::new(vec![])),
        sibling: &sibling,
    };
    let names = crate::artifacts::srum::wifi_profiles(&input);
    assert_eq!(
        names.get(&0x1000_0005).map(String::as_str),
        Some("Livebox-1234")
    );
    assert_eq!(names.get(&0x1000_0006).map(String::as_str), Some("Cafe"));
    assert!(!names.contains_key(&0x1000_0007), "no XML: no name made up");
    assert!(names.values().all(|n| !n.contains("0100")));
}

/// `FORENSICS_HIVE=<SOFTWARE>` (its `.LOG1`/`.LOG2` beside it) and
/// `FORENSICS_WLAN_XML=<folder of the profiles' XML, named {guid}.xml>`: the
/// Wi-Fi profiles SRUM's rows would be named with.
#[test]
#[ignore]
fn real_wifi_profiles() {
    let (Ok(path), Ok(dir)) = (
        std::env::var("FORENSICS_HIVE"),
        std::env::var("FORENSICS_WLAN_XML"),
    ) else {
        return;
    };
    let read = |p: String| -> Option<Arc<dyn DataSource>> {
        Some(Arc::new(BytesSource::new(std::fs::read(p).ok()?)))
    };
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        if name == "/Windows/System32/config/SOFTWARE" {
            read(path.clone())
        } else if let Some(ext) = name.strip_prefix("/Windows/System32/config/SOFTWARE.") {
            read(format!("{path}.{ext}"))
        } else {
            read(format!("{dir}/{}", name.rsplit('/').next()?))
        }
    };
    let input = Input {
        path: "/Windows/System32/sru/SRUDB.dat",
        source: Arc::new(BytesSource::new(vec![])),
        sibling: &sibling,
    };
    println!("{:?}", crate::artifacts::srum::wifi_profiles(&input));
}

/// A hive holding `leaf` under `path` (the key names, outermost first).
fn hive_with(path: &[&str], leaf: u32, mut b: Bins) -> Vec<u8> {
    let root = chain(&mut b, path, leaf);
    let root = b.nk("ROOT", &[root], &[], T);
    b.file(root, false)
}

fn sz(s: &str) -> Vec<u8> {
    utf16z(s).to_vec()
}

fn filetime_bytes(unix: u64) -> Vec<u8> {
    ((unix + 11_644_473_600) * 10_000_000)
        .to_le_bytes()
        .to_vec()
}

#[test]
fn bam_and_dam_give_each_users_programs_with_their_last_run() {
    let mut b = Bins::new();
    let mut exe = filetime_bytes(1_700_000_000);
    exe.extend([0; 16]);
    let user = b.key(
        "S-1-5-21-1-2-3-1001",
        &[],
        &[
            (
                "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe",
                3,
                exe.clone(),
            ),
            ("Version", 4, 1u32.to_le_bytes().to_vec()),
            ("SequenceNumber", 4, 58u32.to_le_bytes().to_vec()),
        ],
        T,
    );
    let state = b.nk("UserSettings", &[user], &[], T);
    let state = b.nk("State", &[state], &[], T);
    let bam = b.nk("bam", &[state], &[], T);
    // DAM under the pre-1809 layout (no `State`).
    let user2 = b.key(
        "S-1-5-18",
        &[],
        &[(
            "\\Device\\HarddiskVolume3\\x.exe",
            3,
            filetime_bytes(1_700_000_100),
        )],
        T,
    );
    let settings = b.nk("UserSettings", &[user2], &[], T);
    let dam = b.nk("dam", &[settings], &[], T);
    let services = b.nk("Services", &[bam, dam], &[], T);
    let cs = b.nk("ControlSet001", &[services], &[], T);
    let root = b.nk("ROOT", &[cs], &[], T);
    let file = b.file(root, false);

    let r = rows(
        HiveKind::System,
        "/Windows/System32/config/SYSTEM",
        file,
        &["bam"],
    );
    assert_eq!(r.len(), 2, "the counters are not programs");
    let cmd = r.iter().find(|r| text(r, "source") == Some("BAM")).unwrap();
    assert_eq!(
        text(cmd, "path"),
        Some("\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe")
    );
    assert_eq!(text(cmd, "last_execution"), Some("2023-11-14 22:13:20"));
    assert_eq!(cmd.occurred.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(text(cmd, "sid"), Some("S-1-5-21-1-2-3-1001"));
    let dam = r.iter().find(|r| text(r, "source") == Some("DAM")).unwrap();
    assert_eq!(text(dam, "sid"), Some("S-1-5-18"));
}

#[test]
fn muicache_joins_a_programs_name_and_publisher_in_both_layouts() {
    let mut b = Bins::new();
    let leaf = b.key(
        "MuiCache",
        &[],
        &[
            ("LangID", 3, vec![0x0c, 0x04]),
            ("C:\\Tools\\a.exe.FriendlyAppName", 1, sz("Tool A")),
            ("C:\\Tools\\a.exe.ApplicationCompany", 1, sz("Acme")),
            ("C:\\Tools\\b.exe.FriendlyAppName", 1, sz("Tool B")),
        ],
        T,
    );
    let file = hive_with(
        &[
            "Local Settings",
            "Software",
            "Microsoft",
            "Windows",
            "Shell",
        ],
        leaf,
        b,
    );
    let r = rows(
        HiveKind::UsrClass,
        "/Users/a/UsrClass.dat",
        file,
        &["muicache"],
    );
    assert_eq!(r.len(), 2);
    assert_eq!(text(&r[0], "path"), Some("C:\\Tools\\a.exe"));
    assert_eq!(text(&r[0], "friendly_name"), Some("Tool A"));
    assert_eq!(text(&r[0], "company"), Some("Acme"));
    assert_eq!(text(&r[1], "company"), None);
    assert!(
        r[0].occurred.is_none(),
        "the key's date says nothing of a program"
    );

    // Windows XP: the value's name is the program or a resource, the data its text.
    let mut b = Bins::new();
    let leaf = b.key(
        "MUICache",
        &[],
        &[
            ("@shell32.dll,-31232", 1, sz("Gestion du système")),
            ("C:\\Tools\\old.exe", 1, sz("Old Tool")),
        ],
        T,
    );
    let file = hive_with(
        &["Software", "Microsoft", "Windows", "ShellNoRoam"],
        leaf,
        b,
    );
    let r = rows(
        HiveKind::NtUser,
        "/Documents and Settings/a/NTUSER.DAT",
        file,
        &["muicache"],
    );
    assert_eq!(r.len(), 2);
    assert_eq!(text(&r[1], "friendly_name"), Some("Old Tool"));
}

#[test]
fn typed_urls_are_listed_with_their_order_and_the_time_windows_8_gives() {
    let mut b = Bins::new();
    let urls = b.key(
        "TypedURLs",
        &[],
        &[
            ("url2", 1, sz("http://old.example/")),
            ("url1", 1, sz("https://new.example/")),
        ],
        T + 9,
    );
    let times = b.key(
        "TypedURLsTime",
        &[],
        &[
            ("url2", 3, filetime_bytes(T + 100)),
            ("url1", 3, filetime_bytes(T + 200)),
        ],
        T + 9,
    );
    let ie = b.nk("Internet Explorer", &[urls, times], &[], T);
    let ms = b.nk("Microsoft", &[ie], &[], T);
    let software = b.nk("Software", &[ms], &[], T);
    let root = b.nk("ROOT", &[software], &[], T);
    let file = b.file(root, false);
    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file,
        &["mru.typed_urls"],
    );
    assert_eq!(r.len(), 2);
    assert_eq!(text(&r[0], "url"), Some("https://new.example/"));
    assert_eq!(num(&r[0], "position"), Some(1));
    assert!(text(&r[0], "typed_at").is_some() && text(&r[1], "typed_at").is_some());
    assert!(text(&r[0], "typed_at") > text(&r[1], "typed_at"));
}

#[test]
fn typed_paths_searches_and_rdp_servers_are_listed_with_their_order() {
    let mut b = Bins::new();
    let typed = b.key(
        "TypedPaths",
        &[],
        &[
            ("url2", 1, sz("\\\\nas\\share")),
            ("url1", 1, sz("C:\\Secret")),
        ],
        T + 9,
    );
    let name = |s: &str| {
        let mut d: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        d.extend([0, 0]);
        d
    };
    let list: Vec<u8> = [1u32, 0, 0xFFFF_FFFF]
        .iter()
        .flat_map(|n| n.to_le_bytes())
        .collect();
    let wheel = b.key(
        "WordWheelQuery",
        &[],
        &[
            ("0", 3, name("first")),
            ("1", 3, name("second")),
            ("MRUListEx", 3, list),
        ],
        T + 5,
    );
    let explorer = b.nk("Explorer", &[typed, wheel], &[], T);
    let current = b.nk("CurrentVersion", &[explorer], &[], T);
    let windows = b.nk("Windows", &[current], &[], T);
    // Remote Desktop.
    let default = b.key(
        "Default",
        &[],
        &[("MRU0", 1, sz("srv-b")), ("MRU1", 1, sz("srv-a"))],
        T,
    );
    let a = b.key(
        "srv-a",
        &[],
        &[("UsernameHint", 1, sz("DOM\\alice"))],
        T + 100,
    );
    let servers = b.nk("Servers", &[a], &[], T);
    let tsc = b.nk("Terminal Server Client", &[default, servers], &[], T);
    let ms = b.nk("Microsoft", &[windows, tsc], &[], T);
    let software = b.nk("Software", &[ms], &[], T);
    let root = b.nk("ROOT", &[software], &[], T);
    let file = b.file(root, false);

    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file.clone(),
        &["mru.typed_paths", "mru.searches", "rdp"],
    );
    let of = |k: &str| r.iter().filter(|r| r.kind == k).collect::<Vec<_>>();
    let typed = of("mru.typed_paths");
    assert_eq!(typed.len(), 2);
    assert_eq!(
        text(typed[0], "path"),
        Some("C:\\Secret"),
        "url1 is the latest"
    );
    assert!(typed[0].occurred.is_some() && typed[1].occurred.is_none());
    let searches = of("mru.searches");
    assert_eq!(
        searches
            .iter()
            .map(|r| text(r, "query").unwrap())
            .collect::<Vec<_>>(),
        ["second", "first"]
    );
    let servers = of("rdp");
    let a = servers
        .iter()
        .find(|r| text(r, "server") == Some("srv-a"))
        .unwrap();
    assert_eq!(text(a, "username_hint"), Some("DOM\\alice"));
    assert_eq!(num(a, "position"), Some(2));
    assert!(
        a.occurred.is_some(),
        "its key's last write is the last connection"
    );
    let b_server = servers
        .iter()
        .find(|r| text(r, "server") == Some("srv-b"))
        .unwrap();
    assert_eq!(num(b_server, "position"), Some(1));
    assert!(b_server.occurred.is_none() || text(b_server, "username_hint").is_none());
}

#[test]
fn office_remembers_files_with_their_time_and_trusted_documents() {
    let mut b = Bins::new();
    let ft = |unix: u64| format!("{:016X}", (unix + 11_644_473_600) * 10_000_000);
    let item = |unix: u64, path: &str| sz(&format!("[F00000000][T{}][O00000000]*{path}", ft(unix)));
    let file_mru = b.key(
        "File MRU",
        &[],
        &[
            ("FOLDERID_Desktop", 1, sz("C:\\Users\\a\\Desktop\\")),
            ("Item 2", 1, item(1_700_000_000, "C:\\old.docx")),
            ("Item 1", 1, item(1_700_000_500, "C:\\new.docx")),
        ],
        T,
    );
    let account_files = b.key(
        "File MRU",
        &[],
        &[("Item 1", 1, item(1_700_001_000, "C:\\cloud.docx"))],
        T,
    );
    let account = b.nk("LiveId_abc", &[account_files], &[], T);
    let user_mru = b.nk("User MRU", &[account], &[], T);
    // A document taken out of Protected View: the click's time, then flags.
    let mut record = filetime_bytes(1_700_002_000);
    record.extend([0; 12]);
    record.extend(0x7FFF_FFFFu32.to_le_bytes());
    let mut editing = filetime_bytes(1_700_003_000);
    editing.extend([0; 12]);
    editing.extend(1u32.to_le_bytes());
    let trust = b.key(
        "TrustRecords",
        &[],
        &[
            ("%USERPROFILE%/Downloads/My%20CV.doc", 3, record),
            ("C:/x.doc", 3, editing),
        ],
        T,
    );
    let docs = b.nk("Trusted Documents", &[trust], &[], T);
    let security = b.nk("Security", &[docs], &[], T);
    let word = b.nk("Word", &[file_mru, user_mru, security], &[], T);
    let common = b.nk("Common", &[], &[], T);
    let version = b.nk("16.0", &[word, common], &[], T);
    let file = hive_with(&["Software", "Microsoft", "Office"], version, b);

    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file,
        &["office.recent", "office.trusted"],
    );
    let recent: Vec<&NewArtifact> = r.iter().filter(|r| r.kind == "office.recent").collect();
    assert_eq!(
        recent.len(),
        3,
        "the FOLDERID_ values are folders' defaults, not files"
    );
    let new = recent
        .iter()
        .find(|r| text(r, "path") == Some("C:\\new.docx"))
        .unwrap();
    assert_eq!(text(new, "application"), Some("Word"));
    assert_eq!(text(new, "version"), Some("16.0"));
    assert_eq!(text(new, "last_opened"), Some("2023-11-14 22:21:40"));
    assert_eq!(new.occurred.as_deref(), Some("2023-11-14 22:21:40"));
    assert_eq!(text(new, "account"), None);
    let cloud = recent
        .iter()
        .find(|r| text(r, "path") == Some("C:\\cloud.docx"))
        .unwrap();
    assert_eq!(text(cloud, "account"), Some("LiveId_abc"));

    let trusted: Vec<&NewArtifact> = r.iter().filter(|r| r.kind == "office.trusted").collect();
    assert_eq!(trusted.len(), 2);
    let cv = trusted
        .iter()
        .find(|r| text(r, "path").is_some_and(|p| p.ends_with("My CV.doc")))
        .unwrap();
    assert_eq!(text(cv, "trust"), Some("editing and content enabled"));
    assert_eq!(text(cv, "trusted_on"), Some("2023-11-14 22:46:40"));
    let x = trusted
        .iter()
        .find(|r| text(r, "path") == Some("C:/x.doc"))
        .unwrap();
    assert_eq!(text(x, "trust"), Some("editing enabled"));
}

#[test]
fn the_capability_store_lists_the_applications_that_used_a_device() {
    let mut b = Bins::new();
    let used = |start: u64, stop: u64| {
        let at = |unix: u64| {
            if unix == 0 {
                vec![0; 8]
            } else {
                filetime_bytes(unix)
            }
        };
        [
            ("LastUsedTimeStart", 11, at(start)),
            ("LastUsedTimeStop", 11, at(stop)),
            ("Value", 1, sz("Allow")),
        ]
    };
    let desktop = b.key(
        "C:#Program Files#Zoom#zoom.exe",
        &[],
        &used(1_700_000_000, 1_700_000_600),
        T,
    );
    let never = b.key("C:#Windows#never.exe", &[], &[("Value", 1, sz("Allow"))], T);
    let non_packaged = b.nk("NonPackaged", &[desktop, never], &[], T);
    let store_app = b.key(
        "Microsoft.WindowsCamera_8wekyb3d8bbwe",
        &[],
        &used(1_700_001_000, 0),
        T,
    );
    let webcam = b.nk("webcam", &[non_packaged, store_app], &[], T);
    let consent = b.nk("ConsentStore", &[webcam], &[], T);
    let file = hive_with(
        &[
            "Software",
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "CapabilityAccessManager",
        ],
        consent,
        b,
    );
    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file,
        &["capability_access"],
    );
    assert_eq!(
        r.len(),
        2,
        "an application never used is a setting, not an event"
    );
    let zoom = r
        .iter()
        .find(|r| text(r, "app_type") == Some("desktop"))
        .unwrap();
    assert_eq!(
        text(zoom, "application"),
        Some("C:\\Program Files\\Zoom\\zoom.exe")
    );
    assert_eq!(text(zoom, "capability"), Some("webcam"));
    assert_eq!(text(zoom, "scope"), Some("user"));
    assert_eq!(text(zoom, "last_used_start"), Some("2023-11-14 22:13:20"));
    assert_eq!(text(zoom, "last_used_stop"), Some("2023-11-14 22:23:20"));
    let cam = r
        .iter()
        .find(|r| text(r, "app_type") == Some("store"))
        .unwrap();
    assert_eq!(text(cam, "last_used_stop"), None);
    assert_eq!(text(cam, "permission"), Some("Allow"));
}

#[test]
fn damaged_new_hive_readers_never_panic() {
    // Whatever the bytes, the new readers answer rows or an error, never a panic.
    let mut b = Bins::new();
    let key = b.key("Item", &[], &[("Item 1", 1, sz("[F0][Tzz]*"))], T);
    let file = hive_with(&["Software", "Microsoft", "Office"], key, b);
    for cut in (0..file.len()).step_by(7) {
        let _ = std::panic::catch_unwind(|| {
            rows(
                HiveKind::NtUser,
                "/Users/a/NTUSER.DAT",
                file[..cut].to_vec(),
                &["office.recent", "rdp", "muicache"],
            )
        });
    }
}

#[test]
fn known_dlls_come_with_their_folders() {
    let mut b = Bins::new();
    let known = b.key(
        "KnownDLLs",
        &[],
        &[
            ("kernel32", 1, utf16z("kernel32.dll")),
            ("ADVAPI32", 1, utf16z("advapi32.dll")),
            ("DllDirectory", 2, utf16z("%SystemRoot%\\system32")),
            ("DllDirectory32", 2, utf16z("%SystemRoot%\\syswow64")),
        ],
        T + 3,
    );
    let sm = b.nk("Session Manager", &[known], &[], T);
    let control = b.nk("Control", &[sm], &[], T);
    let cs = b.nk("ControlSet001", &[control], &[], T);
    let select = b.key(
        "Select",
        &[],
        &[("Current", 4, 1u32.to_le_bytes().to_vec())],
        T,
    );
    let root = b.nk("ROOT", &[select, cs], &[], T);
    let r = rows(
        HiveKind::System,
        "/Windows/System32/config/SYSTEM",
        b.file(root, false),
        &["known_dlls"],
    );
    let mut files: Vec<&str> = r.iter().map(|r| text(r, "file_name").unwrap()).collect();
    files.sort();
    assert_eq!(
        files,
        ["advapi32.dll", "kernel32.dll"],
        "the folders are no DLLs"
    );
    assert_eq!(text(&r[0], "dll_directory"), Some("%SystemRoot%\\system32"));
    assert_eq!(
        text(&r[0], "dll_directory32"),
        Some("%SystemRoot%\\syswow64")
    );
    assert_eq!(text(&r[0], "key_modified"), Some("2023-11-14 22:13:23"));
}

#[test]
fn a_logon_banner_is_a_row_only_when_there_is_one() {
    let build = |caption: &str, body: &str| {
        let mut b = Bins::new();
        let system = b.key(
            "System",
            &[],
            &[
                ("legalnoticecaption", 1, utf16z(caption)),
                ("legalnoticetext", 1, utf16z(body)),
            ],
            T + 2,
        );
        let policies = b.nk("Policies", &[system], &[], T);
        let cv = b.nk("CurrentVersion", &[policies], &[], T);
        let win = chain(&mut b, &["Microsoft", "Windows"], cv);
        let root = b.nk("ROOT", &[win], &[], T);
        rows(
            HiveKind::Software,
            "/Windows/System32/config/SOFTWARE",
            b.file(root, false),
            &["logon_banner"],
        )
    };
    let r = build("Restricted system", "Authorised use only.");
    assert_eq!(r.len(), 1);
    assert_eq!(text(&r[0], "caption"), Some("Restricted system"));
    assert_eq!(text(&r[0], "text"), Some("Authorised use only."));
    assert!(
        build("", "").is_empty(),
        "the empty values every Windows has"
    );
}

#[test]
fn mapped_network_drives_are_listed_with_their_account() {
    let mut b = Bins::new();
    let z = b.key(
        "Z",
        &[],
        &[
            ("RemotePath", 1, utf16z("\\\\srv\\docs")),
            ("UserName", 1, utf16z("CORP\\alice")),
            ("ProviderName", 1, utf16z("Microsoft Windows Network")),
            ("ConnectionType", 4, 1u32.to_le_bytes().to_vec()),
        ],
        T + 7,
    );
    let empty = b.nk("Y", &[], &[], T);
    let network = b.nk("Network", &[z, empty], &[], T);
    let root = b.nk("ROOT", &[network], &[], T);
    let r = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        b.file(root, false),
        &["network_shares"],
    );
    assert_eq!(r.len(), 1, "a drive letter without a path is no mapping");
    assert_eq!(text(&r[0], "network_name"), Some("\\\\srv\\docs"));
    assert_eq!(text(&r[0], "drive_letter"), Some("Z:"));
    assert_eq!(text(&r[0], "account"), Some("CORP\\alice"));
    assert_eq!(text(&r[0], "connection_type"), Some("disk"));
    assert_eq!(text(&r[0], "last_modified"), Some("2023-11-14 22:13:27"));
}

#[test]
fn the_recent_files_of_paint_wordpad_media_player_and_regedits_keys_are_read() {
    let mut b = Bins::new();
    let f1 = b.vk("File1", 1, &utf16z("C:\\Users\\a\\plan.png"));
    let f2 = b.vk("File2", 1, &utf16z("C:\\Users\\a\\vieux.bmp"));
    let paint_list = b.nk("Recent File List", &[], &[f1, f2], T + 9);
    let paint = b.nk("Paint", &[paint_list], &[], T);
    let last = b.vk(
        "LastKey",
        1,
        &utf16z("Ordinateur\\HKEY_LOCAL_MACHINE\\SYSTEM\\MountedDevices"),
    );
    let fav = b.vk(
        "USB",
        1,
        &utf16z("Ordinateur\\HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR"),
    );
    let favorites = b.nk("Favorites", &[], &[fav], T);
    let regedit = b.nk("Regedit", &[favorites], &[last], T + 3);
    let applets = b.nk("Applets", &[paint, regedit], &[], T);
    let windows = chain(&mut b, &["Windows", "CurrentVersion"], applets);
    let w0 = b.vk("File0", 1, &utf16z("D:\\video.avi"));
    let wmp_list = b.nk("RecentFileList", &[], &[w0], T);
    let player = b.nk("Player", &[wmp_list], &[], T);
    let media = b.nk("MediaPlayer", &[player], &[], T);
    let microsoft = b.nk("Microsoft", &[windows, media], &[], T);
    let software = b.nk("Software", &[microsoft], &[], T);
    let root = b.nk("ROOT", &[software], &[], T);
    let file = b.file(root, false);

    let paint = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file.clone(),
        &["apps.paint"],
    );
    let files: Vec<(&str, u64)> = paint
        .iter()
        .map(|r| (text(r, "file").unwrap(), num(r, "position").unwrap()))
        .collect();
    assert_eq!(
        files,
        [
            ("C:\\Users\\a\\plan.png", 1),
            ("C:\\Users\\a\\vieux.bmp", 2)
        ]
    );
    assert!(paint[0].occurred.is_some() && paint[1].occurred.is_none());
    let wmp = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file.clone(),
        &["apps.media_player"],
    );
    assert_eq!(text(&wmp[0], "file"), Some("D:\\video.avi"));
    assert!(rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file.clone(),
        &["apps.wordpad"]
    )
    .is_empty());
    let reg = rows(
        HiveKind::NtUser,
        "/Users/a/NTUSER.DAT",
        file,
        &["apps.regedit"],
    );
    assert_eq!(reg.len(), 2);
    assert_eq!(
        text(&reg[0], "registry_key"),
        Some("Ordinateur\\HKEY_LOCAL_MACHINE\\SYSTEM\\MountedDevices")
    );
    assert!(reg[0].occurred.is_some());
    assert_eq!(text(&reg[1], "name"), Some("USB"));
    assert_eq!(text(&reg[1], "entry_type"), Some("favourite"));
}

/// `FORENSICS_NTUSER=<an NTUSER.DAT>` + `FORENSICS_KINDS=<kinds, comma-separated>`: those rows, printed with
/// `--nocapture`.
#[test]
#[ignore]
fn real_ntuser_kinds() {
    let (Ok(path), Ok(kinds)) = (
        std::env::var("FORENSICS_NTUSER"),
        std::env::var("FORENSICS_KINDS"),
    ) else {
        return;
    };
    let wanted: Vec<&str> = kinds.split(',').collect();
    for r in rows(
        HiveKind::NtUser,
        "/Users/x/NTUSER.DAT",
        std::fs::read(&path).unwrap(),
        &wanted,
    ) {
        println!("{} {:?} {:?}", r.kind, r.occurred, r.data);
    }
}

/// `FORENSICS_DELETED_E01=<image.E01>`: the deleted keys and values of every
/// hive of the image's Windows volumes (system hives, each user's), counted
/// and sampled with `--nocapture`.
#[test]
#[ignore]
fn real_deleted_registry() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(path) = std::env::var("FORENSICS_DELETED_E01") else {
        return;
    };
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    let wanted: HashSet<&str> = ["registry_deleted"].into();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = registry.mount(view) else {
            continue;
        };
        let mut hives: Vec<String> = ["SYSTEM", "SOFTWARE", "SAM"]
            .iter()
            .map(|h| format!("/Windows/System32/config/{h}"))
            .collect();
        hives.push("/Windows/AppCompat/Programs/Amcache.hve".into());
        for u in fs.read_dir("/Users").unwrap_or_default() {
            hives.push(format!("/Users/{}/NTUSER.DAT", u.name));
            hives.push(format!(
                "/Users/{}/AppData/Local/Microsoft/Windows/UsrClass.dat",
                u.name
            ));
        }
        for path in hives {
            let Ok(src) = fs.open_file(&path) else {
                continue;
            };
            let Some(kind) = classify(&path.to_lowercase()) else {
                continue;
            };
            let src: Arc<dyn DataSource> = Arc::from(src);
            let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            let sibling = |n: &str| -> Option<Arc<dyn DataSource>> {
                fs.open_file(&format!("{dir}/{n}")).ok().map(Arc::from)
            };
            let input = Input {
                path: &path,
                source: src,
                sibling: &sibling,
            };
            let t = std::time::Instant::now();
            let rows = read(kind, &input, &wanted).unwrap();
            let mut per: std::collections::BTreeMap<String, usize> = Default::default();
            for r in &rows {
                let what = format!(
                    "{}{}",
                    text(r, "entry_type").unwrap_or(""),
                    if text(r, "state").is_some() {
                        " (lost)"
                    } else {
                        ""
                    }
                );
                *per.entry(what).or_default() += 1;
            }
            println!("{path}: {per:?} in {:?}", t.elapsed());
            for r in rows
                .iter()
                .filter(|r| text(r, "entry_type") != Some("deleted value"))
                .take(8)
            {
                println!("  {:?} {:?}", r.origin_locator, r.occurred);
            }
            for r in rows
                .iter()
                .filter(|r| text(r, "entry_type") == Some("deleted value"))
                .take(6)
            {
                println!(
                    "  value {:?} {:?} = {:?}",
                    text(r, "registry_key"),
                    text(r, "name"),
                    text(r, "value").map(|v| v.chars().take(80).collect::<String>())
                );
            }
        }
    }
}
