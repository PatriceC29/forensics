use super::*;
use std::collections::BTreeMap;

fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn int(out: &mut Vec<u8>, field: u64, n: u64) {
    varint(out, field << 3);
    varint(out, n);
}

fn bytes(out: &mut Vec<u8>, field: u64, b: &[u8]) {
    varint(out, (field << 3) | 2);
    varint(out, b.len() as u64);
    out.extend(b);
}

/// A device, and the device's session: its header and one tab of two pages,
/// the second shown, the tab pinned.
#[test]
fn the_account_s_devices_and_their_tabs_are_read() {
    let mut device = Vec::new();
    bytes(&mut device, 1, b"GUID1");
    bytes(&mut device, 2, b"PC-BUREAU");
    int(&mut device, 3, 1);
    bytes(&mut device, 5, b"127.0");
    int(&mut device, 8, 1_700_000_000_000);
    bytes(&mut device, 11, b"Latitude");
    bytes(&mut device, 12, b"Dell");
    let mut header = Vec::new();
    bytes(&mut header, 3, b"PC-BUREAU");
    let mut session = Vec::new();
    bytes(&mut session, 1, b"GUID1");
    bytes(&mut session, 2, &header);
    let page = |url: &[u8], title: &[u8], ms: u64| {
        let mut p = Vec::new();
        bytes(&mut p, 2, url);
        bytes(&mut p, 4, title);
        int(&mut p, 6, 1);
        int(&mut p, 9, ms);
        p
    };
    let mut tab = Vec::new();
    int(&mut tab, 1, 5);
    int(&mut tab, 2, 4);
    int(&mut tab, 4, 1);
    int(&mut tab, 5, 1);
    bytes(
        &mut tab,
        7,
        &page(b"https://a.example/", b"A", 1_700_000_000_000),
    );
    bytes(
        &mut tab,
        7,
        &page(b"https://b.example/", b"B", 1_700_000_060_000),
    );
    let mut tab_record = Vec::new();
    bytes(&mut tab_record, 1, b"GUID1");
    bytes(&mut tab_record, 3, &tab);
    let mut records = BTreeMap::new();
    records.insert(b"device_info-dt-GUID1".to_vec(), device);
    records.insert(b"device_info-md-GUID1".to_vec(), vec![1, 2, 3]);
    records.insert(b"sessions-dt-\x00GUID1\xff".to_vec(), session);
    records.insert(b"sessions-dt-\x00GUID1\x05".to_vec(), tab_record);
    let rows = rows_of(&records, "Chrome", "Default");
    let devices: Vec<_> = rows.iter().filter(|r| r.kind == DEVICES).collect();
    assert_eq!(devices.len(), 1);
    let d = &devices[0].data;
    assert_eq!(d["device"], "PC-BUREAU");
    assert_eq!(d["device_type"], "Windows");
    assert_eq!(d["manufacturer"], "Dell");
    assert_eq!(d["model"], "Latitude");
    assert_eq!(d["last_updated"], "2023-11-14 22:13:20");
    let tabs: Vec<_> = rows.iter().filter(|r| r.kind == SESSIONS).collect();
    assert_eq!(tabs.len(), 2);
    assert_eq!(tabs[0].data["device"], "PC-BUREAU");
    assert_eq!(tabs[0].data["transition"], "typed");
    assert_eq!(tabs[1].data["url"], "https://b.example/");
    assert_eq!(tabs[1].data["session_current"], "yes");
    assert_eq!(tabs[1].data["session_pinned"], "yes");
    assert_eq!(tabs[1].data["visit_time"], "2023-11-14 22:14:20");
    // Damaged records: no row, no panic.
    let mut bad = BTreeMap::new();
    bad.insert(b"device_info-dt-X".to_vec(), vec![0xff, 0xff]);
    bad.insert(b"sessions-dt-Y".to_vec(), vec![0x1a, 0x7f, 1]);
    assert!(rows_of(&bad, "Chrome", "Default").is_empty());
}
