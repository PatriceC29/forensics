use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;

/// Two runs of an invented profile `ann`: the first over two days (its time goes back), the second on
/// a day of its own.
const LOG: &str = r#"[13:50:00.100 UTC] persistence/settings.cpp:119 : Debug: No settings file found, using defaults
[13:50:00.200 UTC] main.cpp:312 : Debug: commit:  0123456789abcdef
[13:50:10.100 UTC] persistence/settings.cpp:2452 : Debug: Creating new profile settings in  "C:/Users/ann/AppData/Roaming/tox\\ann.ini"
[13:50:10.200 UTC] persistence/history.cpp:240 : Debug: Database created at schema version 4
[13:50:15.000 UTC] core/core.cpp:485 : Debug: "Connecting to a bootstrap node..."
[13:50:20.000 UTC] core/core.cpp:447 : Debug: Connected to the DHT
[13:51:00.280 UTC] core/core.cpp:699 : Debug: Requested friendship of  0
[14:12:00.832 UTC] widget/widget.cpp:2227 : Debug: auto away activated at "16:12:00"
[14:20:00.981 UTC] core/corefile.cpp:159 : Debug: "sendFile: Created file sender 0 with friend 0"
[14:20:10.376 UTC] core/corefile.cpp:429 : Debug: onFileControlCallback: Received resume for file  0 : 0
[01:10:00.306 UTC] core/core.cpp:450 : Debug: Disconnected from the DHT
[06:40:00.589 UTC] net/updatecheck.cpp:118 : Warning: Failed to check for update: QNetworkReply::HostNotFoundError
[08:30:00.200 UTC] main.cpp:75 : Debug: Cleanup success
[10:20:00.293 UTC] persistence/settings.cpp:123 : Debug: "Loading settings from C:/Users/ann/AppData/Roaming/tox/qtox.ini"
[10:20:00.305 UTC] main.cpp:312 : Debug: commit:  0123456789abcdef
[10:20:03.029 UTC] persistence/profile.cpp:146 : Debug: Loading tox save  "C:/Users/ann/AppData/Roaming/tox\\ann.tox"
[10:20:10.000 UTC] core/corefile.cpp:360 : Debug: "Received file request 0:65536 kind 1"
[10:30:00.804 UTC] core/corefile.cpp:329 : Debug: "Received empty avatar request 0:65536"
not a line of the log
"#;

fn history_db() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&format!("
CREATE TABLE peers (id INTEGER PRIMARY KEY, public_key TEXT NOT NULL UNIQUE);
CREATE TABLE aliases (id INTEGER PRIMARY KEY, owner INTEGER, display_name BLOB NOT NULL, UNIQUE(owner, display_name));
CREATE TABLE history (id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, chat_id INTEGER NOT NULL, sender_alias INTEGER NOT NULL, message BLOB NOT NULL, file_id INTEGER);
CREATE TABLE file_transfers (id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL, file_restart_id BLOB NOT NULL, file_name BLOB NOT NULL, file_path BLOB NOT NULL, file_hash BLOB NOT NULL, file_size INTEGER NOT NULL, direction INTEGER NOT NULL, file_state INTEGER NOT NULL);
INSERT INTO peers VALUES (0, '{bb}'), (1, '{aa}');
INSERT INTO aliases VALUES (1, 1, CAST('ann' AS BLOB)), (2, 0, CAST('Bob' AS BLOB));
INSERT INTO file_transfers VALUES (1, 0, x'01', CAST('a.png' AS BLOB), CAST('C:/a.png' AS BLOB), zeroblob(32), 10, 0, 5);
-- 2024-01-02 13:51:00 and 14:20:00 UTC: the friend request and the file sent.
INSERT INTO history VALUES (1, 1704203460391, 0, 1, CAST('/me offers friendship, \"Salut\"' AS BLOB), NULL);
INSERT INTO history VALUES (2, 1704205200990, 0, 1, CAST('' AS BLOB), 1);
", bb = "BB".repeat(32), aa = "AA".repeat(32))).unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

/// A Tox state whose own key is `AA..` and one friend `BB..` named Bob.
fn tox() -> Vec<u8> {
    let mut b = vec![0, 0, 0, 0];
    b.extend(0x15ed_1b1f_u32.to_le_bytes());
    let mut section = |kind: u16, d: &[u8]| {
        b.extend((d.len() as u32).to_le_bytes());
        b.extend(kind.to_le_bytes());
        b.extend(0x01ce_u16.to_le_bytes());
        b.extend(d);
    };
    let mut keys = vec![0; 4];
    keys.extend([0xaa; 64]);
    section(1, &keys);
    let mut f = vec![0u8; 2216];
    f[1..33].copy_from_slice(&[0xbb; 32]);
    f[1060..1063].copy_from_slice(b"Bob");
    f[1188..1190].copy_from_slice(&3u16.to_be_bytes());
    section(3, &f);
    section(255, &[]);
    b
}

fn rows(history: bool) -> Vec<NewArtifact> {
    let db = history_db();
    let sibling = move |name: &str| -> Option<Arc<dyn DataSource>> {
        match name {
            "ann.db" if history => Some(Arc::new(BytesSource::new(db.clone()))),
            "ann.tox" => Some(Arc::new(BytesSource::new(tox()))),
            _ => None,
        }
    };
    read(&Input {
        path: "/Users/ann/AppData/Roaming/tox/qtox.log",
        source: Arc::new(BytesSource::new(LOG.as_bytes().to_vec())),
        sibling: &sibling,
    })
    .unwrap()
}

fn field(r: &NewArtifact, k: &str) -> Option<String> {
    r.data.get(k).and_then(|v| v.as_str()).map(str::to_string)
}

#[test]
fn the_log_gives_its_runs_events_and_friends() {
    let rows = rows(true);
    let events: Vec<String> = rows.iter().map(|r| field(r, "event").unwrap()).collect();
    assert_eq!(
        events,
        [
            "started",
            "profile created",
            "history created",
            "connected to the Tox network",
            "friend request sent",
            "away (inactive)",
            "file sent",
            "file accepted by the friend",
            "disconnected from the Tox network",
            "warning",
            "closed",
            "started",
            "profile opened",
            "avatar asked by a friend",
        ]
    );
    let sent = &rows[6];
    assert_eq!(field(sent, "friend").as_deref(), Some("0 (Bob)"));
    assert_eq!(field(sent, "profile").as_deref(), Some("ann"));
    assert_eq!(field(sent, "time_of_day").as_deref(), Some("14:20:00.981"));
    assert_eq!(rows[11].data["log_session"], serde_json::json!(2));
    // The away line gives the local time, so the offset.
    assert_eq!(
        field(&rows[5], "detail").as_deref(),
        Some("local time 16:12:00 (UTC+2)")
    );
}

#[test]
fn a_day_is_dated_only_by_its_events_found_in_the_history() {
    let rows = rows(true);
    // The first day: its friend request and file sent are in the history on 2024-01-02.
    for r in &rows[..8] {
        assert_eq!(
            field(r, "deduced_date").as_deref(),
            Some("2024-01-02"),
            "{r:?}"
        );
        assert!(field(r, "dated_by").unwrap().starts_with("deduced: "));
    }
    assert_eq!(rows[6].occurred.as_deref(), Some("2024-01-02 14:20:00"));
    // The next day of the same run, and the second run: nothing to date them by.
    for r in &rows[8..] {
        assert!(field(r, "deduced_date").is_none(), "{r:?}");
        assert!(r.occurred.is_none());
        assert!(field(r, "time_of_day").is_some());
    }
    // Without the history, no date at all.
    assert!(rows_without_history().iter().all(|r| r.occurred.is_none()));
}

fn rows_without_history() -> Vec<NewArtifact> {
    rows(false)
}

#[test]
fn damaged_lines_are_skipped_never_panicked_on() {
    for bad in [
        "[",
        "[99:99:99.999 UTC] x : Debug: y",
        "[12:00:00.5 UTC]",
        "[1:2:3.4 UTC] a : b",
    ] {
        assert!(stamp(bad).is_none() || parts(stamp(bad).unwrap().1).is_none());
    }
    assert_eq!(offset("00:30:00", 23 * 3_600_000), Some("UTC+1:30".into()));
    assert_eq!(offset("22:00:00", 3_600_000), Some("UTC-3".into()));
}

/// `FORENSICS_QTOX_DIR`: a real `tox` folder, extracted (`qtox.log`, `<profile>.db`, `<profile>.tox`).
#[test]
#[ignore]
fn real_qtox_log() {
    let Ok(dir) = std::env::var("FORENSICS_QTOX_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        std::fs::read(dir.join(name))
            .ok()
            .map(|b| Arc::new(BytesSource::new(b)) as Arc<dyn DataSource>)
    };
    let rows = read(&Input {
        path: "/Users/x/AppData/Roaming/tox/qtox.log",
        source: Arc::new(BytesSource::new(
            std::fs::read(dir.join("qtox.log")).unwrap(),
        )),
        sibling: &sibling,
    })
    .unwrap();
    for r in &rows {
        println!(
            "{} {} {:<10} {:<34} {:<10} {}",
            r.data["log_session"],
            field(r, "time_of_day").unwrap_or_default(),
            field(r, "deduced_date").unwrap_or_default(),
            field(r, "event").unwrap_or_default(),
            field(r, "friend").unwrap_or_default(),
            field(r, "detail").unwrap_or_default()
        );
    }
    println!("{} rows", rows.len());
}
