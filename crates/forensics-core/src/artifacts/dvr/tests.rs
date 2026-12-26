use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;

/// A record as the recorder writes it: a header ending in its time (big-endian), the JSON, a line feed.
fn record(json: &str, written: u32) -> Vec<u8> {
    let mut r = vec![
        0x06, 0x02, 0x03, 0x00, 0x00, 0x7B, 0xDF, 0x08, 0x00, 0x04, 0x83, 0x19, 0x01, 0x01, 0x01,
    ];
    r.extend(written.to_be_bytes());
    r.extend(json.as_bytes());
    r.push(b'\n');
    r
}

#[test]
fn the_recorders_events_are_read_once_each_with_the_time_they_were_written() {
    let a = r#"{"EventAction":"Log_EventStart","Log_Code":"appEventVideoBlind","Log_Index":2,"Log_LinkRec":[1],"Log_LinkRecTime":"2026-01-01 08:00:00","ReserveType":780,"info_log.starttime":"2026-01-01 08:00:00"}"#;
    let b = r#"{"EventAction":"Log_EventEnd","Log_Code":"appEventMotion","Log_Index":1,"info_log.endtime":"2026-01-02 08:00:00"}"#;
    let mut disk = vec![0u8; 1000];
    disk.extend(record(a, 1_767_254_400));
    disk.extend(b"{\"not\":\"a record\"}\n{broken");
    disk.extend(record(b, 1_767_340_800));
    // The same record again (a copy the recorder keeps): read once.
    disk.extend(record(a, 1_767_254_400));
    let rows = read(&Input {
        path: "/_DHFS/reserved area 0.bin",
        source: Arc::new(BytesSource::new(disk)),
        sibling: &|_| None,
    })
    .unwrap();
    assert_eq!(rows.len(), 2);
    let f = |r: &NewArtifact, k: &str| r.data.get(k).and_then(|v| v.as_str()).map(str::to_string);
    assert_eq!(f(&rows[0], "code").as_deref(), Some("appEventVideoBlind"));
    assert_eq!(f(&rows[0], "time").as_deref(), Some("2026-01-01 08:00:00"));
    // The header's time: 1767254400 is 2026-01-01 08:00:00, the recorder's clock.
    assert_eq!(
        f(&rows[0], "logged").as_deref(),
        Some("2026-01-01 08:00:00")
    );
    assert_eq!(f(&rows[0], "linked").as_deref(), Some("1"));
    assert_eq!(f(&rows[1], "action").as_deref(), Some("Log_EventEnd"));
    assert!(
        rows[0].occurred.is_none(),
        "the recorder's clock is no UTC date"
    );
    assert!(is_reserved_area("/_dhfs/reserved area 0.bin"));
    // Logins, settings changed, the disk's areas: kept, by category.
    let more = [
        r#"{"Log_Time":"2026-01-01 09:00:00","LoginGroup":"admin","LoginIPAddr":"192.0.2.7","LoginUser":"admin"}"#,
        r#"{"Detail":[{"ID":"DHCP","Value":["Non","Oui"]}],"Group":"user","IP":"ugm_main.userSt_LoginLocal","Log_Name":"Log_Network","Name":"Network","User":"default"}"#,
        r#"{"Log_WorkdirChange":"\/dev\/sda(1)-->\/dev\/sda(2) reason(0)"}"#,
        r#"{"something":"else"}"#,
    ];
    let mut disk = Vec::new();
    for (i, m) in more.iter().enumerate() {
        disk.extend(record(m, 1_767_258_000 + i as u32));
    }
    let rows = read(&Input {
        path: "/_DHFS/reserved area 0.bin",
        source: Arc::new(BytesSource::new(disk)),
        sibling: &|_| None,
    })
    .unwrap();
    assert_eq!(rows.len(), 3, "an object of another kind is no record");
    assert_eq!(f(&rows[0], "category").as_deref(), Some("login"));
    assert_eq!(f(&rows[0], "user").as_deref(), Some("admin"));
    assert_eq!(f(&rows[0], "ip_address").as_deref(), Some("192.0.2.7"));
    assert_eq!(f(&rows[0], "time").as_deref(), Some("2026-01-01 09:00:00"));
    assert_eq!(f(&rows[1], "category").as_deref(), Some("setting"));
    assert_eq!(f(&rows[1], "detail").as_deref(), Some("DHCP: Non -> Oui"));
    assert_eq!(f(&rows[1], "user").as_deref(), Some("default"));
    assert_eq!(f(&rows[2], "category").as_deref(), Some("disk area"));
    assert!(f(&rows[2], "detail").unwrap().contains("sda(1)-->"));
    // What the treatment picks it by: its path, as the volume lists it.
    assert_eq!(
        crate::artifacts::classify("/_DHFS/reserved area 0.bin"),
        Some(crate::artifacts::Role::DvrLog)
    );
}

/// `FORENSICS_DVR_REGION`: bytes of a recorder's reserved blocks, extracted. The events read, by code.
#[test]
#[ignore]
fn real_dvr_region() {
    let Ok(path) = std::env::var("FORENSICS_DVR_REGION") else {
        return;
    };
    let rows = read(&Input {
        path: "/_DHFS/reserved area 0.bin",
        source: Arc::new(BytesSource::new(std::fs::read(path).unwrap())),
        sibling: &|_| None,
    })
    .unwrap();
    let mut by = std::collections::BTreeMap::new();
    for r in &rows {
        let code = r
            .data
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
            .to_string();
        let action = r
            .data
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
            .to_string();
        *by.entry((code, action)).or_insert(0) += 1;
    }
    println!("{} events: {by:?}", rows.len());
    for r in rows.iter().take(3) {
        println!("{:?} {:?}", r.data.get("time"), r.data.get("logged"));
    }
}
