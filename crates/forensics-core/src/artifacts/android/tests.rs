use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;

fn rows_of(kind: Kind, path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
    // A file named by its full path is looked for on the host (the real files).
    let host = |name: &str| -> Option<Arc<dyn DataSource>> {
        let bytes = std::fs::read(name).ok()?;
        Some(Arc::new(BytesSource::new(bytes)))
    };
    let input = Input {
        path,
        source: Arc::new(BytesSource::new(bytes)),
        sibling: &host,
    };
    read(kind, &input).unwrap()
}

pub(super) fn sqlite(sql: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    std::fs::read(path).unwrap()
}

fn text<'a>(a: &'a NewArtifact, k: &str) -> Option<&'a str> {
    a.data.get(k)?.as_str()
}

#[test]
fn files_are_told_by_android_paths() {
    let is = |p: &str| identify(p);
    assert_eq!(is("/Dump/data/system/packages.xml"), Some(Kind::Packages));
    assert_eq!(
        is("/data/misc/wifi/WifiConfigStore.xml"),
        Some(Kind::WifiNetworks)
    );
    assert_eq!(
        is("/data/misc/bluedroid/bt_config.conf"),
        Some(Kind::Bluetooth)
    );
    assert_eq!(is("/data/system_ce/0/accounts_ce.db"), Some(Kind::Accounts));
    assert_eq!(
        is("/data/data/com.android.providers.calendar/databases/calendar.db"),
        Some(Kind::Calendar)
    );
    assert_eq!(
        is("/data/data/com.google.android.providers.media.module/databases/external.db"),
        Some(Kind::Media)
    );
    // Another application's calendar is not the provider's.
    assert_eq!(
        is("/data/data/com.citymapper.app.release/databases/calendar.db"),
        None
    );
    assert_eq!(is("/Users/ada/Library/Calendars/calendar.db"), None);
    assert_eq!(
        is("/Dump/data/system/battery-history/1767000000000.bh"),
        Some(Kind::Battery)
    );
}

#[test]
fn packages_give_install_times() {
    let xml = br#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<packages>
    <version sdkVersion="29" />
    <package name="com.whatsapp" codePath="/data/app/com.whatsapp-1==" publicFlags="600000000" ft="18bcfe56800" it="18bcfe56800" ut="18bd50bc400" version="261234567" userId="10123" installer="com.android.vending">
        <sigs count="1"><cert index="1" key="3082" /></sigs>
    </package>
    <package name="android" codePath="/system/framework" publicFlags="1" version="29" userId="1000" />
</packages>"#;
    let rows = rows_of(Kind::Packages, "/data/system/packages.xml", xml.to_vec());
    assert_eq!(rows.len(), 2);
    let w = &rows[0];
    assert_eq!(text(w, "package"), Some("com.whatsapp"));
    assert_eq!(text(w, "installer"), Some("com.android.vending"));
    assert_eq!(text(w, "first_installed"), Some("2023-11-14 22:13:20"));
    assert_eq!(w.data["version_code"], 261234567);
    assert_eq!(w.occurred.as_deref(), text(w, "last_updated"));
    assert!(text(w, "system").is_none());
    assert_eq!(text(&rows[1], "system"), Some("yes"));
    // A damaged binary XML says nothing.
    assert!(rows_of(
        Kind::Packages,
        "/data/system/packages.xml",
        b"ABX\0....".to_vec()
    )
    .is_empty());
}

#[test]
fn wifi_networks_keep_their_pass_phrase() {
    let xml = br#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<WifiConfigStoreData>
<int name="Version" value="1" />
<NetworkList>
<Network>
<WifiConfiguration>
<string name="ConfigKey">&quot;Livebox-0000&quot;WPA_PSK</string>
<string name="SSID">&quot;Livebox-0000&quot;</string>
<null name="BSSID" />
<string name="PreSharedKey">&quot;secret phrase&quot;</string>
<string name="DefaultGwMacAddress">02:00:00:00:00:01</string>
<boolean name="HiddenSSID" value="true" />
<int name="NumAssociation" value="3" />
<string name="CreatorName">com.google.android.setupwizard</string>
<long name="LAST_HAS_INTERNET_TS" value="1700000000000" />
</WifiConfiguration>
</Network>
<Network>
<WifiConfiguration>
<string name="SSID">&quot;&quot;Cafe&quot;&quot;</string>
<string name="ConfigKey">&quot;&quot;Cafe&quot;&quot;NONE</string>
</WifiConfiguration>
</Network>
</NetworkList>
</WifiConfigStoreData>"#;
    let rows = rows_of(
        Kind::WifiNetworks,
        "/data/misc/wifi/WifiConfigStore.xml",
        xml.to_vec(),
    );
    assert_eq!(rows.len(), 2);
    let n = &rows[0];
    assert_eq!(text(n, "ssid"), Some("Livebox-0000"));
    // A name with quotes of its own keeps them: only Android's pair goes.
    assert_eq!(text(&rows[1], "ssid"), Some("\"Cafe\""));
    assert_eq!(text(&rows[1], "security"), Some("NONE"));
    assert_eq!(text(n, "security"), Some("WPA_PSK"));
    assert_eq!(text(n, "password"), Some("secret phrase"));
    assert_eq!(text(n, "gateway_mac"), Some("02:00:00:00:00:01"));
    assert_eq!(text(n, "hidden"), Some("yes"));
    assert_eq!(n.data["associations"], 3);
    assert_eq!(text(n, "last_internet"), Some("2023-11-14 22:13:20"));
}

#[test]
fn bluetooth_devices_come_from_the_ini() {
    let conf = "[Info]\nTimeCreated = 2023-11-14\n\n[Adapter]\nAddress = 02:00:00:00:00:02\n\n[02:00:00:00:00:03]\nTimestamp = 1700000000\nName = Casque BT\nDevType = 1\nDevClass = 2360324\nLinkKey = abcd\n";
    let rows = rows_of(
        Kind::Bluetooth,
        "/data/misc/bluedroid/bt_config.conf",
        conf.as_bytes().to_vec(),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "name"), Some("Casque BT"));
    assert_eq!(text(&rows[0], "address"), Some("02:00:00:00:00:03"));
    assert_eq!(text(&rows[0], "type"), Some("classic"));
    assert_eq!(text(&rows[0], "bt_last_seen"), Some("2023-11-14 22:13:20"));
    assert_eq!(text(&rows[0], "paired"), Some("yes"));
}

#[test]
fn accounts_count_their_tokens() {
    let db = sqlite(
        "CREATE TABLE accounts (_id INTEGER PRIMARY KEY, name TEXT, type TEXT, password TEXT);
         CREATE TABLE authtokens (_id INTEGER PRIMARY KEY, accounts_id INTEGER, type TEXT, authtoken TEXT);
         INSERT INTO accounts VALUES (1, 'ada@example.org', 'com.google', NULL);
         INSERT INTO accounts VALUES (2, 'Signal', 'org.thoughtcrime.securesms', 'x');
         INSERT INTO accounts VALUES (3, 'Reddit', 'com.reddit.account', '');
         INSERT INTO authtokens VALUES (1, 1, 'a', 't'), (2, 1, 'b', 'u');",
    );
    let rows = rows_of(Kind::Accounts, "/data/system_ce/0/accounts_ce.db", db);
    assert_eq!(rows.len(), 3);
    assert_eq!(text(&rows[0], "name"), Some("ada@example.org"));
    // An empty password is none.
    assert!(text(&rows[2], "has_password").is_none());
    assert_eq!(rows[0].data["tokens"], 2);
    assert!(text(&rows[0], "has_password").is_none());
    assert_eq!(text(&rows[1], "has_password"), Some("yes"));
}

#[test]
fn calendar_events_name_their_calendar() {
    let db = sqlite(
        "CREATE TABLE Calendars (_id INTEGER PRIMARY KEY, account_name TEXT, calendar_displayName TEXT);
         CREATE TABLE Events (_id INTEGER PRIMARY KEY, calendar_id INTEGER, title TEXT, dtstart INTEGER, dtend INTEGER,
           allDay INTEGER, eventLocation TEXT, description TEXT, organizer TEXT, rrule TEXT, deleted INTEGER);
         INSERT INTO Calendars VALUES (1, 'ada@example.org', 'Jours fériés');
         INSERT INTO Events VALUES (1, 1, 'La Toussaint', 1761955200000, 1762041600000, 1, NULL, NULL, NULL, NULL, 0);",
    );
    let rows = rows_of(
        Kind::Calendar,
        "/data/data/com.android.providers.calendar/databases/calendar.db",
        db,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "title"), Some("La Toussaint"));
    assert_eq!(
        text(&rows[0], "calendar_name"),
        Some("Jours fériés (ada@example.org)")
    );
    assert_eq!(text(&rows[0], "start"), Some("2025-11-01 00:00:00"));
    assert_eq!(text(&rows[0], "all_day"), Some("yes"));
    assert!(text(&rows[0], "is_deleted").is_none());
}

#[test]
fn media_leaves_folders_out() {
    let db = sqlite(
        "CREATE TABLE files (_id INTEGER PRIMARY KEY, _data TEXT, _size INTEGER, format INTEGER, date_added INTEGER,
           date_modified INTEGER, mime_type TEXT, _display_name TEXT, latitude REAL, longitude REAL, datetaken INTEGER,
           bucket_display_name TEXT, media_type INTEGER, width INTEGER, height INTEGER, duration INTEGER,
           owner_package_name TEXT);
         INSERT INTO files VALUES (1, '/storage/emulated/0/DCIM', 0, 12289, 1, 1, NULL, 'DCIM', NULL, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
         INSERT INTO files VALUES (2, '/storage/emulated/0/DCIM/Camera/IMG_1.jpg', 4096, 14337, 1700000000, 1700000001,
           'image/jpeg', 'IMG_1.jpg', 48.5, -4.25, 1700000000000, 'Camera', 1, 4000, 3000, NULL, 'com.huawei.camera');",
    );
    let rows = rows_of(
        Kind::Media,
        "/data/data/com.android.providers.media/databases/external.db",
        db,
    );
    assert_eq!(rows.len(), 1);
    let m = &rows[0];
    assert_eq!(text(m, "name"), Some("IMG_1.jpg"));
    assert_eq!(text(m, "type"), Some("image"));
    assert_eq!(text(m, "latitude"), Some("48.500000"));
    assert_eq!(text(m, "taken"), Some("2023-11-14 22:13:20"));
    assert_eq!(m.occurred.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(m.data["width"], 4000);
}

/// A table of 300 numbered rows, six of them deleted without being wiped: what
/// SQLite leaves in the file.
fn with_deleted(create: &str, insert: impl Fn(u32) -> String, key: &str) -> Vec<u8> {
    let mut sql = format!("PRAGMA secure_delete=OFF; {create}");
    for i in 1..=300 {
        sql.push_str(&insert(i));
    }
    sql.push_str(&format!("DELETE FROM {key} IN (4, 8, 12, 16, 20, 24);"));
    sqlite(&sql)
}

#[test]
fn rows_deleted_from_the_android_databases_are_listed_after_the_live_ones_and_marked() {
    // Downloads.
    let db = with_deleted(
        "CREATE TABLE downloads (_id INTEGER PRIMARY KEY, title TEXT, uri TEXT, _data TEXT, mimetype TEXT,
           total_bytes INTEGER, status INTEGER, lastmod INTEGER, referer TEXT, notificationpackage TEXT);",
        |i| {
            format!(
                "INSERT INTO downloads VALUES ({i}, 'file-{i}.zip', 'https://dl.example/file-{i}.zip', '/sdcard/file-{i}.zip',
                   'application/zip', 1000, 200, 1700000000000, NULL, 'com.android.chrome');"
            )
        },
        "downloads WHERE _id",
    );
    let rows = rows_of(
        Kind::Downloads,
        "/data/data/com.android.providers.downloads/databases/downloads.db",
        db,
    );
    let (gone, live): (Vec<_>, Vec<_>) = rows.iter().partition(|a| text(a, "deleted").is_some());
    assert_eq!(live.len(), 294);
    assert!(gone.iter().any(|a| text(a, "title") == Some("file-4.zip")));
    assert!(live.iter().all(|a| text(a, "title") != Some("file-4.zip")));
    // The rows that are there come first.
    assert!(rows[..294].iter().all(|a| text(a, "deleted").is_none()));

    // The media index: the files the phone once held.
    let db = with_deleted(
        "CREATE TABLE files (_id INTEGER PRIMARY KEY, _data TEXT, _size INTEGER, format INTEGER, date_added INTEGER,
           date_modified INTEGER, mime_type TEXT, _display_name TEXT, latitude REAL, longitude REAL, datetaken INTEGER,
           bucket_display_name TEXT, media_type INTEGER, width INTEGER, height INTEGER, duration INTEGER,
           owner_package_name TEXT);",
        |i| {
            format!(
                "INSERT INTO files VALUES ({i}, '/storage/emulated/0/DCIM/Camera/IMG_{i}.jpg', 4096, 14337, 1700000000, 1700000001,
                   'image/jpeg', 'IMG_{i}.jpg', NULL, NULL, 1700000000000, 'Camera', 1, 4000, 3000, NULL, NULL);"
            )
        },
        "files WHERE _id",
    );
    let rows = rows_of(
        Kind::Media,
        "/data/data/com.android.providers.media/databases/external.db",
        db,
    );
    assert_eq!(
        rows.iter().filter(|a| text(a, "deleted").is_none()).count(),
        294
    );
    assert!(rows
        .iter()
        .any(|a| text(a, "name") == Some("IMG_4.jpg") && text(a, "deleted").is_some()));

    // The calendar: an event the provider flagged `deleted` is a row of its own
    // (`is_deleted`), distinct from one removed from the file (`deleted`).
    let db = with_deleted(
        "CREATE TABLE Calendars (_id INTEGER PRIMARY KEY, account_name TEXT, calendar_displayName TEXT);
         CREATE TABLE Events (_id INTEGER PRIMARY KEY, calendar_id INTEGER, title TEXT, dtstart INTEGER, dtend INTEGER,
           allDay INTEGER, eventLocation TEXT, description TEXT, organizer TEXT, rrule TEXT, deleted INTEGER);",
        |i| {
            format!(
                "INSERT INTO Events VALUES ({i}, 1, 'event-{i}', 1761955200000, 1762041600000, 0, NULL, NULL, NULL, NULL, 0);"
            )
        },
        "Events WHERE _id",
    );
    let rows = rows_of(
        Kind::Calendar,
        "/data/data/com.android.providers.calendar/databases/calendar.db",
        db,
    );
    assert_eq!(
        rows.iter().filter(|a| text(a, "deleted").is_none()).count(),
        294
    );
    assert!(rows
        .iter()
        .any(|a| text(a, "title") == Some("event-4") && text(a, "deleted").is_some()));
}

#[test]
fn damaged_files_never_panic() {
    for kind in [
        Kind::Packages,
        Kind::WifiNetworks,
        Kind::Bluetooth,
        Kind::Accounts,
        Kind::Calendar,
        Kind::Downloads,
        Kind::Media,
        Kind::Users,
        Kind::Permissions,
        Kind::SystemEvents,
        Kind::PlayStore,
        Kind::Keep,
        Kind::ProtonMail,
        Kind::GalleryVault,
        Kind::CalculatorVault,
        Kind::UsageStats,
        Kind::Location,
    ] {
        for bytes in [
            Vec::new(),
            vec![0xff; 300],
            b"<a><b></a>".to_vec(),
            // A record claiming more than the file holds, and nesting.
            vec![0x12, 0xff, 0xff, 0xff, 0xff, 0x0f, 1, 2, 3],
            vec![0x12, 0x02, 0x12, 0x00, 0x12, 0x03],
        ] {
            let none = |_: &str| None;
            let input = Input {
                path: "/x",
                source: Arc::new(BytesSource::new(bytes)),
                sibling: &none,
            };
            let _ = read(kind, &input);
        }
    }
}

/// `FORENSICS_ANDROID_DATA=<…/Dump/data>`: a real extraction's data partition.
#[test]
#[ignore]
fn real_android_files() {
    let root = std::env::var("FORENSICS_ANDROID_DATA").expect("FORENSICS_ANDROID_DATA");
    for (kind, rel) in [
        (Kind::Packages, "system/packages.xml"),
        (Kind::WifiNetworks, "misc/wifi/WifiConfigStore.xml"),
        (
            Kind::WifiNetworks,
            "misc/apexdata/com.android.wifi/WifiConfigStore.xml",
        ),
        (
            Kind::Permissions,
            "misc_de/0/apexdata/com.android.permission/runtime-permissions.xml",
        ),
        (
            Kind::Media,
            "data/com.google.android.providers.media.module/databases/external.db",
        ),
        (Kind::Bluetooth, "misc/bluedroid/bt_config.conf"),
        (Kind::Accounts, "system_ce/0/accounts_ce.db"),
        (
            Kind::Calendar,
            "data/com.android.providers.calendar/databases/calendar.db",
        ),
        (
            Kind::Downloads,
            "data/com.android.providers.downloads/databases/downloads.db",
        ),
        (
            Kind::Media,
            "data/com.android.providers.media/databases/external.db",
        ),
        (Kind::Users, "system/users/0.xml"),
        (Kind::Permissions, "system/users/0/runtime-permissions.xml"),
        (
            Kind::SystemEvents,
            "system/dropbox/SYSTEM_BOOT@1700000000000.txt",
        ),
        (
            Kind::PlayStore,
            "data/com.android.vending/databases/localappstate.db",
        ),
        (Kind::Keep, "data/com.google.android.keep/databases/keep.db"),
        (
            Kind::ProtonMail,
            "data/ch.protonmail.android/databases/db-mail",
        ),
        (
            Kind::GalleryVault,
            "media/0/.galleryvault_DoNotDelete_1700000000/backup/gv_db.dat",
        ),
        (
            Kind::CalculatorVault,
            "data/com.calculator.lock.hide.photo.video/databases/note_contact.db",
        ),
        (Kind::UsageStats, "system/usagestats/0/daily/1700006400000"),
        (
            Kind::UsageStats,
            "system_ce/0/usagestats/daily/1699000000000",
        ),
        (Kind::UsageStats, "system/usagestats/0/yearly/1690000000000"),
        (
            Kind::Location,
            "data/com.google.android.gms/databases/odlh-storage.db",
        ),
    ] {
        let path = format!("{root}/{rel}");
        let Ok(bytes) = std::fs::read(&path) else {
            eprintln!("{rel}: absent");
            continue;
        };
        let rows = rows_of(kind, &path, bytes);
        eprintln!(
            "{rel}: {} rows; first {:?}",
            rows.len(),
            rows.first().map(|r| (&r.title, &r.occurred))
        );
        for r in rows.iter().take(2) {
            eprintln!("    {} {:?}", r.kind, r.data);
        }
    }
}

#[test]
fn the_media_index_is_handed_on_in_parts() {
    let db = sqlite(
        "CREATE TABLE files (_id INTEGER PRIMARY KEY, _data TEXT, format INTEGER, _display_name TEXT);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10001)
         INSERT INTO files SELECT i, '/storage/emulated/0/f' || i, 0, 'f' || i FROM n;",
    );
    let none = |_: &str| None;
    let input = Input {
        path: "/data/data/com.android.providers.media/databases/external.db",
        source: Arc::new(BytesSource::new(db)),
        sibling: &none,
    };
    let mut parts = Vec::new();
    let rest = read_parts(Kind::Media, &input, &mut |rows| parts.push(rows.len())).unwrap();
    assert_eq!((parts, rest.len()), (vec![10_000], 1));
}

/// Every Android file the readers know passes the treatment's path pre-filter
/// (the file table is narrowed by it before any file is identified).
#[test]
fn every_android_file_passes_the_path_prefilter() {
    let mut prefilter = crate::case::like::LikeSet::new(super::super::PATH_PREFILTERS);
    for path in [
        "/Dump/data/system/packages.xml",
        "/system/packages.xml",
        "/Dump/data/misc/wifi/WifiConfigStore.xml",
        "/Dump/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml",
        "/Dump/data/misc/bluedroid/bt_config.conf",
        "/Dump/data/system_ce/0/accounts_ce.db",
        "/Dump/data/data/com.android.providers.calendar/databases/calendar.db",
        "/Dump/data/data/com.android.providers.downloads/databases/downloads.db",
        "/Dump/data/data/com.android.providers.media/databases/external.db",
        "/Dump/data/data/com.google.android.providers.media.module/databases/external.db",
        "/Dump/data/system/users/0.xml",
        "/Dump/data/system/users/0/runtime-permissions.xml",
        "/Dump/data/system/dropbox/SYSTEM_BOOT@1700000000000.txt",
        "/Dump/data/system/dropbox/data_app_crash@1700000000000.txt.gz",
        "/Dump/data/data/com.android.vending/databases/localappstate.db",
        "/Dump/data/data/com.google.android.keep/databases/keep.db",
        "/Dump/data/data/ch.protonmail.android/databases/db-mail",
        "/Dump/data/media/0/.galleryvault_DoNotDelete_1700000000/backup/gv_db.dat",
        "/Dump/data/data/com.calculator.lock.hide.photo.video/databases/note_contact.db",
        "/Dump/data/system/usagestats/0/daily/1700006400000",
        "/Dump/data/system/usagestats/0/yearly/1690000000000",
        "/Dump/data/system_ce/0/usagestats/daily/1699000000000",
        "/Dump/data/data/com.google.android.gms/databases/odlh-storage.db",
        "/Dump/data/system/battery-history/12.bin",
        "/Dump/data/system/battery-history/temporary/3/1767000000000.bh",
        "/Dump/data/system/batterystats.bin",
        "/Dump/data/system/batterystats-checkin.bin",
        "/Dump/data/log/batterystats/newbatterystats250101120000",
        "/Dump/data/data/com.sec.android.sdhms/databases/sec_batterystats_history",
        "/Dump/data/data/com.google.android.apps.turbo/databases/turbo.db",
        "/Dump/data/user_de/0/com.android.settings/databases/battery-usage-db-v10",
        "/Dump/data/log/dubai/dubai.db",
        "/Dump/splash2/charge_monitor/chargeReport-E000000000-2026-03-01-07-00-00",
        "/Dump/data/user_de/0/com.huawei.systemmanager/files/smart_charge/base/power.db",
        "/Dump/data/user_de/10/com.huawei.systemmanager/databases/smartpowerprovider.db",
        "/extra/Secrets/secrets.json",
        "/Dump/data/data/com.samsung.android.networkdiagnostic/databases/NetworkDiagnostic_Database_Secure",
    ] {
        assert!(identify(path).is_some(), "{path} is not identified");
        assert!(
            prefilter.is_match(&path.to_lowercase()),
            "{path} is filtered out"
        );
    }
}

#[test]
fn a_file_belongs_to_its_android_user() {
    assert_eq!(
        user_of("/Dump/data/system_ce/10/accounts_ce.db").as_deref(),
        Some("10")
    );
    assert_eq!(
        user_of("/Dump/data/system_ce/0/accounts_ce.db").as_deref(),
        Some("0")
    );
    assert_eq!(
        user_of("/Users/examiner/case/data/system/packages.xml"),
        None
    );
    assert_eq!(user_of("/Dump/data/misc/wifi/WifiConfigStore.xml"), None);
    // UFED's layout: user 0's applications under `data/data/`.
    assert_eq!(
        user_of("/Dump/data/data/com.android.providers.calendar/databases/calendar.db").as_deref(),
        Some("0")
    );
    // The folder nearest the file, never one above the extraction.
    assert_eq!(
        user_of("/cases/user/5/Dump/data/data/com.android.providers.media/databases/external.db")
            .as_deref(),
        Some("0")
    );
}

#[test]
fn the_lot_2_files_are_told_by_their_paths() {
    let is = |p: &str| identify(p);
    assert_eq!(is("/Dump/data/system/users/10.xml"), Some(Kind::Users));
    // A user's other files are not the user's record.
    assert_eq!(is("/Dump/data/system/users/0/settings.xml"), None);
    assert_eq!(is("/Dump/data/system/users/userlist.xml"), None);
    assert_eq!(
        is("/Dump/data/system/users/0/runtime-permissions.xml"),
        Some(Kind::Permissions)
    );
    assert_eq!(
        is("/Dump/data/system/dropbox/SYSTEM_BOOT@1700000000000.txt"),
        Some(Kind::SystemEvents)
    );
    assert_eq!(is("/Dump/data/system/dropbox/notes.txt"), None);
    assert_eq!(
        is("/Dump/data/system/usagestats/0/daily/1700006400000"),
        Some(Kind::UsageStats)
    );
    // The folder of versions and the file naming the version are not intervals.
    assert_eq!(is("/Dump/data/system/usagestats/0/version"), None);
    assert_eq!(is("/Dump/data/system_ce/0/usagestats/mappings"), None);
    assert_eq!(
        is("/Dump/data/system_ce/0/usagestats/monthly/1698000000000"),
        Some(Kind::UsageStats)
    );
    assert_eq!(is("/Dump/data/system/usagestats/0/daily/notes"), None);
    assert_eq!(
        is("/Dump/data/data/com.google.android.gms/databases/odlh-storage.db"),
        Some(Kind::Location)
    );
    assert_eq!(
        user_of("/Dump/data/system/usagestats/10/daily/1700006400000").as_deref(),
        Some("10")
    );
    assert_eq!(
        user_of("/Dump/data/system/users/10/runtime-permissions.xml").as_deref(),
        Some("10")
    );
}

#[test]
fn a_user_is_read_from_its_record() {
    let xml = br#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<user id="10" serialNumber="3" flags="48" created="1700000000000" lastLoggedIn="1700003600000" lastLoggedInFingerprint="ACME/PHONE-1/PHONE1:10/user/release-keys">
    <name>Work</name>
</user>"#;
    let rows = rows_of(Kind::Users, "/data/system/users/10.xml", xml.to_vec());
    assert_eq!(rows.len(), 1);
    let u = &rows[0];
    assert_eq!(text(u, "name"), Some("Work"));
    assert_eq!(u.data["user_number"], 10);
    assert_eq!(text(u, "user_last_login"), Some("2023-11-14 23:13:20"));
    assert_eq!(u.occurred.as_deref(), text(u, "user_last_login"));
    // The owner has no name and an unset creation time.
    let owner = rows_of(
        Kind::Users,
        "/data/system/users/0.xml",
        br#"<user id="0" serialNumber="0" flags="19" created="0" lastLoggedIn="1700003600000" />"#
            .to_vec(),
    );
    assert_eq!(owner[0].title.as_deref(), Some("0"));
    assert!(text(&owner[0], "user_created").is_none());
}

#[test]
fn permissions_give_each_grant() {
    let xml = br#"<runtime-permissions version="1" fingerprint="x">
  <pkg name="com.whatsapp">
    <item name="android.permission.CAMERA" granted="true" flags="0" />
    <item name="android.permission.READ_CONTACTS" granted="false" flags="1" />
  </pkg>
  <shared-user name="android.uid.shared">
    <item name="android.permission.RECORD_AUDIO" granted="true" flags="20" />
  </shared-user>
  <package name="com.example.new">
    <permission name="android.permission.READ_SMS" granted="false" flags="2100" />
  </package>
</runtime-permissions>"#;
    let rows = rows_of(
        Kind::Permissions,
        "/data/system/users/0/runtime-permissions.xml",
        xml.to_vec(),
    );
    // Android 11 and later name the element `package` and its items `permission`.
    assert_eq!(rows.len(), 4);
    assert_eq!(text(&rows[3], "permission_flags"), Some("2100"));
    assert_eq!(text(&rows[0], "package"), Some("com.whatsapp"));
    assert_eq!(text(&rows[0], "granted"), Some("yes"));
    assert_eq!(text(&rows[1], "granted"), Some("no"));
    assert_eq!(text(&rows[1], "permission_flags"), Some("1"));
    assert_eq!(text(&rows[2], "package"), Some("android.uid.shared"));
    // Each row's identity is (package, permission): no two are the same.
    assert_eq!(
        rows[0].origin_locator.as_deref(),
        Some("com.whatsapp android.permission.CAMERA")
    );
    assert_ne!(rows[0].origin_locator, rows[1].origin_locator);
}

#[test]
fn a_missing_granted_attribute_means_granted() {
    // Android's own parser treats a missing `granted` as granted, and reads
    // the value case-insensitively.
    let xml = br#"<runtime-permissions>
  <pkg name="com.a">
    <item name="android.permission.CAMERA" />
    <item name="android.permission.READ_SMS" granted="TRUE" />
    <item name="android.permission.READ_CONTACTS" granted="false" />
  </pkg>
</runtime-permissions>"#;
    let rows = rows_of(
        Kind::Permissions,
        "/data/system/users/0/runtime-permissions.xml",
        xml.to_vec(),
    );
    assert_eq!(text(&rows[0], "granted"), Some("yes"));
    assert_eq!(text(&rows[1], "granted"), Some("yes"));
    assert_eq!(text(&rows[2], "granted"), Some("no"));
}

#[test]
fn a_dropbox_entry_is_dated_by_its_name() {
    let rows = rows_of(
        Kind::SystemEvents,
        "/data/system/dropbox/data_app_crash@1700000000000.txt",
        b"Process: com.example.app\nFlags: 0x1\n\njava.lang.Boom".to_vec(),
    );
    let e = &rows[0];
    assert_eq!(text(e, "event_tag"), Some("data_app_crash"));
    assert_eq!(text(e, "event_time"), Some("2023-11-14 22:13:20"));
    assert_eq!(text(e, "process"), Some("com.example.app"));
    assert!(text(e, "details").unwrap().contains("java.lang.Boom"));
}

#[test]
fn the_play_store_lists_the_apps_it_knows() {
    let db = sqlite(
        "CREATE TABLE appstate (package_name STRING, auto_update INTEGER, installer_state INTEGER,
           first_download_ms INTEGER, account STRING, title STRING, last_update_timestamp_ms INTEGER);
         INSERT INTO appstate VALUES ('com.example.chat', 1, 0, 1700000000000, 'ada@example.org', 'Chat', 0);
         INSERT INTO appstate VALUES ('com.huawei.hwid', 1, 0, 0, NULL, NULL, 0);",
    );
    let rows = rows_of(
        Kind::PlayStore,
        "/data/data/com.android.vending/databases/localappstate.db",
        db,
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(
        text(&rows[0], "first_download"),
        Some("2023-11-14 22:13:20")
    );
    assert_eq!(text(&rows[0], "play_account"), Some("ada@example.org"));
    assert_eq!(
        rows[0].occurred.as_deref(),
        text(&rows[0], "first_download")
    );
    // An application with no download time and no title is still listed.
    assert_eq!(rows[1].title.as_deref(), Some("com.huawei.hwid"));
    assert!(rows[1].occurred.is_none());
}

#[test]
fn keep_joins_a_lists_items() {
    let db = sqlite(
        "CREATE TABLE tree_entity (_id INTEGER PRIMARY KEY, title TEXT, time_created INTEGER, time_last_updated INTEGER,
           is_archived INTEGER, is_trashed INTEGER, is_pinned INTEGER, is_deleted INTEGER);
         CREATE TABLE list_item (_id INTEGER PRIMARY KEY, text TEXT, list_parent_id INTEGER, order_in_parent INTEGER,
           is_checked INTEGER, is_deleted INTEGER);
         INSERT INTO tree_entity VALUES (1, 'Courses', 1700000000000, 1700000600000, 0, 1, 0, 0);
         INSERT INTO tree_entity VALUES (2, NULL, 1700000000000, 1700000000000, 0, 0, 0, 0);
         INSERT INTO list_item VALUES (1, 'lait', 1, 2, 0, 0);
         INSERT INTO list_item VALUES (2, 'pain', 1, 1, 1, 0);
         INSERT INTO list_item VALUES (3, 'oublie', 1, 3, 0, 1);
         CREATE TABLE text_search_note_content_content (docid INTEGER PRIMARY KEY, c0text);
         INSERT INTO text_search_note_content_content VALUES (2, 'une idee');
         INSERT INTO text_search_note_content_content VALUES (77, 'note effacee');",
    );
    let rows = rows_of(
        Kind::Keep,
        "/data/data/com.google.android.keep/databases/keep.db",
        db,
    );
    // The second note's text is in the index; a third, no longer in the table,
    // is what the index remembers of a deleted note.
    assert_eq!(rows.len(), 3);
    assert_eq!(text(&rows[1], "note_text"), Some("une idee"));
    assert_eq!(rows[2].title.as_deref(), Some("note effacee"));
    assert_eq!(text(&rows[2], "is_deleted"), Some("yes"));
    let n = &rows[0];
    assert_eq!(text(n, "note_text"), Some("[x] pain\nlait"));
    assert_eq!(text(n, "trashed"), Some("yes"));
    assert_eq!(n.occurred.as_deref(), text(n, "note_updated"));
}

// --- protobuf builders for the statistics and the location store -----------------

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn pb_int(field: u64, v: u64) -> Vec<u8> {
    [varint(field << 3), varint(v)].concat()
}

fn pb_bytes(field: u64, b: &[u8]) -> Vec<u8> {
    [varint(field << 3 | 2), varint(b.len() as u64), b.to_vec()].concat()
}

fn pb_fixed(field: u64, v: i32) -> Vec<u8> {
    [varint(field << 3 | 5), v.to_le_bytes().to_vec()].concat()
}

#[test]
fn usage_statistics_name_packages_through_the_pool() {
    let begin: i64 = 1_700_000_000_000;
    let pool = [
        pb_int(1, 2),
        pb_bytes(2, b"com.example.chat"),
        pb_bytes(2, b"android"),
    ]
    .concat();
    let ran = [
        pb_int(2, 1),
        pb_int(3, 5_000),
        pb_int(4, 90_000),
        pb_int(6, 3),
    ]
    .concat();
    // An application that did not run: its time is minus the beginning.
    let idle = [pb_int(2, 2), pb_int(3, (-begin) as u64)].concat();
    let event = [
        pb_int(2, 2),
        pb_int(5, 60_000),
        pb_int(7, 11),
        pb_int(11, 40 << 16),
    ]
    .concat();
    let file = [
        pb_int(1, 86_400_000),
        pb_bytes(2, &pool),
        pb_bytes(20, &ran),
        pb_bytes(20, &idle),
        pb_bytes(22, &event),
    ]
    .concat();
    let path = format!("/data/system/usagestats/0/daily/{begin}");
    let rows = rows_of(Kind::UsageStats, &path, file.clone());
    assert_eq!(rows.len(), 2);
    // Only one of the two asked for: a run would add the other again each time.
    let input = Input {
        path: &path,
        source: Arc::new(BytesSource::new(file)),
        sibling: &|_| None,
    };
    let role = crate::artifacts::Role::Android(Kind::UsageStats);
    for kind in Kind::UsageStats.kinds() {
        let asked = crate::artifacts::read(role, &input, &[*kind].into(), &Default::default());
        let asked: Vec<_> = asked.unwrap().into_iter().map(|r| r.kind).collect();
        assert_eq!(asked, [*kind]);
    }
    let usage = rows.iter().find(|r| r.kind == "android.app_usage").unwrap();
    assert_eq!(text(usage, "package"), Some("com.example.chat"));
    assert_eq!(text(usage, "usage_interval"), Some("daily"));
    assert_eq!(text(usage, "last_active"), Some("2023-11-14 22:13:25"));
    assert_eq!(usage.data["time_active_ms"], 90_000);
    assert_eq!(usage.data["app_launches"], 3);
    let ev = rows
        .iter()
        .find(|r| r.kind == "android.app_events")
        .unwrap();
    assert_eq!(text(ev, "package"), Some("android"));
    assert_eq!(text(ev, "event_type"), Some("standby bucket changed"));
    assert_eq!(text(ev, "standby_bucket"), Some("rare"));
    assert_eq!(text(ev, "event_time"), Some("2023-11-14 22:14:20"));
}

#[test]
fn a_later_statistics_layout_is_named_through_the_mappings() {
    let begin: i64 = 1_700_000_000_000;
    // `mappings`: token 7 is a package, its names after it by index.
    let mapping = [
        pb_int(1, 9),
        pb_bytes(
            2,
            &[
                pb_int(1, 7),
                pb_bytes(2, b"com.example.chat"),
                pb_bytes(2, b"com.example.chat.Main"),
            ]
            .concat(),
        ),
    ]
    .concat();
    let ran = [pb_int(1, 7), pb_int(3, 5_000), pb_int(4, 90_000)].concat();
    // An event: package token, class token 1, time, type 1.
    let event = [pb_int(1, 7), pb_int(2, 1), pb_int(3, 60_000), pb_int(5, 1)].concat();
    // A package the mappings do not know.
    let lost = [pb_int(1, 99), pb_int(3, 5_000), pb_int(4, 1_000)].concat();
    let file = [
        pb_int(1, 86_400_000),
        pb_int(2, 1),
        pb_int(3, 1),
        pb_bytes(20, &ran),
        pb_bytes(20, &lost),
        pb_bytes(22, &event),
    ]
    .concat();
    let path = format!("/data/system_ce/0/usagestats/daily/{begin}");
    assert_eq!(identify(&path), Some(Kind::UsageStats));
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        (name == "/data/system_ce/0/usagestats/mappings")
            .then(|| Arc::new(BytesSource::new(mapping.clone())) as Arc<dyn DataSource>)
    };
    let input = Input {
        path: &path,
        source: Arc::new(BytesSource::new(file.clone())),
        sibling: &sibling,
    };
    let rows = read(Kind::UsageStats, &input).unwrap();
    let usage: Vec<_> = rows
        .iter()
        .filter(|r| r.kind == "android.app_usage")
        .collect();
    assert_eq!(text(usage[0], "package"), Some("com.example.chat"));
    assert_eq!(usage[0].data["time_active_ms"], 90_000);
    assert_eq!(text(usage[1], "package"), Some("(token 99)"));
    let ev = rows
        .iter()
        .find(|r| r.kind == "android.app_events")
        .unwrap();
    assert_eq!(text(ev, "class_name"), Some("com.example.chat.Main"));
    assert_eq!(text(ev, "event_type"), Some("activity resumed"));
    // Without the mappings the tokens stay.
    let none = |_: &str| None;
    let input = Input {
        path: &path,
        source: Arc::new(BytesSource::new(file)),
        sibling: &none,
    };
    let rows = read(Kind::UsageStats, &input).unwrap();
    assert_eq!(text(&rows[0], "package"), Some("(token 7)"));
}

#[test]
fn location_segments_give_positions() {
    let at = |lat: i32, lng: i32| [pb_fixed(1, lat), pb_fixed(2, lng)].concat();
    let visit = pb_bytes(1, &pb_bytes(4, &pb_bytes(5, &at(488_500_010, 23_500_020))));
    let movement = pb_bytes(
        2,
        &[
            pb_bytes(1, &at(488_502_000, 23_501_000)),
            pb_bytes(2, &at(488_510_030, 23_520_000)),
        ]
        .concat(),
    );
    let lats: Vec<u8> = [488_500_010i32, 488_501_000, 488_503_000]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let lngs: Vec<u8> = [23_500_020i32, 23_502_000, 23_503_000]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let path = pb_bytes(
        3,
        &[pb_bytes(4, &lats), pb_bytes(5, &lngs), pb_bytes(6, &[5, 9])].concat(),
    );
    let db = sqlite(
        "CREATE TABLE semantic_segment_table (_id INTEGER PRIMARY KEY, semantic_segment BLOB,
           start_timestamp_seconds INTEGER, end_timestamp_seconds INTEGER);",
    );
    // The blobs are bound from the test, never written into SQL text.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("o.db");
    std::fs::write(&file, &db).unwrap();
    let conn = rusqlite::Connection::open(&file).unwrap();
    for (i, body) in [visit, movement, path].iter().enumerate() {
        conn.execute(
            "INSERT INTO semantic_segment_table VALUES (?1, ?2, 1700000000, 1700003600)",
            rusqlite::params![i as i64 + 1, pb_bytes(3, body)],
        )
        .unwrap();
    }
    drop(conn);
    let rows = rows_of(
        Kind::Location,
        "/data/data/com.google.android.gms/databases/odlh-storage.db",
        std::fs::read(&file).unwrap(),
    );
    let points: Vec<_> = rows
        .iter()
        .filter(|r| r.kind == "android.location_points")
        .collect();
    // The third point has no offset: it is placed, not dated.
    assert_eq!(points.len(), 3);
    assert_eq!(text(points[0], "point_time"), Some("2023-11-14 22:18:20"));
    assert_eq!(text(points[1], "point_time"), Some("2023-11-14 22:22:20"));
    assert!(text(points[2], "point_time").is_none());
    assert_eq!(text(points[1], "latitude"), Some("48.850100"));
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|r| r.kind == "android.location_segments")
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(text(&rows[0], "segment_kind"), Some("visit"));
    assert_eq!(text(&rows[0], "latitude"), Some("48.850001"));
    assert_eq!(text(&rows[0], "longitude"), Some("2.350002"));
    assert_eq!(text(&rows[0], "segment_start"), Some("2023-11-14 22:13:20"));
    assert_eq!(text(&rows[1], "segment_kind"), Some("activity"));
    assert_eq!(text(&rows[1], "end_latitude"), Some("48.851003"));
    assert_eq!(text(&rows[2], "segment_kind"), Some("path"));
    assert_eq!(rows[2].data["path_points"], 3);
}

#[test]
fn a_binary_xml_is_read_like_the_text_one() {
    // `<user id="7" ...>` as Android 12 and later write it.
    let rows = rows_of(
        Kind::Users,
        "/data/system/users/7.xml",
        crate::abx::tests::sample(),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].data["user_number"], 7);
}

#[test]
fn proton_mail_lists_its_messages_with_their_state_and_never_opens_what_is_sealed() {
    let db = sqlite(
        "CREATE TABLE AddressEntity (addressId TEXT, email TEXT);
         CREATE TABLE MessageEntity (userId TEXT, messageId TEXT, subject TEXT, unread INTEGER, toList TEXT, ccList TEXT, bccList TEXT,
           time INTEGER, size INTEGER, isReplied INTEGER, isRepliedAll INTEGER, isForwarded INTEGER, flags INTEGER,
           sender_address TEXT, sender_name TEXT);
         CREATE TABLE MessageBodyEntity (userId TEXT, messageId TEXT, body TEXT, mimeType TEXT);
         CREATE TABLE MessageAttachmentEntity (userId TEXT, messageId TEXT, attachmentId TEXT, name TEXT, size INTEGER);
         INSERT INTO AddressEntity VALUES ('a1', 'me@example.org');
         INSERT INTO MessageEntity VALUES ('u', 'm1', 'Hello', 0, '[{\"address\":\"pal@example.org\",\"name\":\"A Pal\",\"group\":\"\"}]', '[]', '[]',
           1720529259, 239, 0, 0, 0, 8198, 'me@example.org', '');
         INSERT INTO MessageEntity VALUES ('u', 'm2', 'Re: Hello', 1, '[{\"address\":\"me@example.org\",\"name\":\"me@example.org\",\"group\":\"\"}]', '[{\"address\":\"c@example.org\",\"name\":\"\"}]', '[]',
           1720877251, 4628138, 1, 0, 0, 9261, 'pal@example.org', 'A Pal');
         INSERT INTO MessageBodyEntity VALUES ('u', 'm1', '-----BEGIN PGP MESSAGE-----\nVersion: x\n\nabc', 'text/plain');
         INSERT INTO MessageBodyEntity VALUES ('u', 'm2', '<p>kept in the clear</p>', 'text/html');
         INSERT INTO MessageAttachmentEntity VALUES ('u', 'm2', 'a1', 'photo.jpg', 4000000);",
    );
    let rows = rows_of(
        Kind::ProtonMail,
        "/data/data/ch.protonmail.android/databases/db-mail",
        db,
    );
    assert_eq!(rows.len(), 2);
    let a = &rows[0];
    assert_eq!(a.title.as_deref(), Some("Hello"));
    assert_eq!(text(a, "mail_time"), Some("2024-07-09 12:47:39"));
    assert_eq!(text(a, "direction"), Some("sent"));
    assert_eq!(text(a, "recipients"), Some("A Pal <pal@example.org>"));
    assert_eq!(text(a, "body_state"), Some("OpenPGP message, not opened"));
    assert!(text(a, "body").is_none());
    let b = &rows[1];
    assert_eq!(text(b, "direction"), Some("received"));
    assert_eq!(text(b, "sender"), Some("A Pal <pal@example.org>"));
    assert_eq!(text(b, "recipients"), Some("me@example.org"));
    assert_eq!(text(b, "cc"), Some("c@example.org"));
    assert_eq!(text(b, "unread"), Some("yes"));
    assert_eq!(text(b, "replied"), Some("yes"));
    assert_eq!(text(b, "attachments"), Some("photo.jpg (4000000 bytes)"));
    assert_eq!(text(b, "body"), Some("<p>kept in the clear</p>"));
    // Without the optional tables, the messages are still listed.
    let bare = sqlite(
        "CREATE TABLE MessageEntity (userId TEXT, messageId TEXT, subject TEXT, time INTEGER, flags INTEGER, sender_address TEXT);
         INSERT INTO MessageEntity VALUES ('u', 'x', 'Only', 1720529259, 1, 's@example.org');",
    );
    let rows = rows_of(
        Kind::ProtonMail,
        "/data/data/ch.protonmail.android/databases/db-mail",
        bare,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "direction"), Some("received"));
}

/// A real `db-mail` (`FORENSICS_PROTON_DB`, its `-wal` beside it).
#[test]
#[ignore]
fn real_proton_mail() {
    let Ok(path) = std::env::var("FORENSICS_PROTON_DB") else {
        return;
    };
    let rows = rows_of(Kind::ProtonMail, &path, std::fs::read(&path).unwrap());
    println!("{} messages", rows.len());
    for r in &rows {
        println!(
            "{:?} {:?} {:?} from {:?} to {:?} att {:?} {:?}",
            text(r, "mail_time"),
            text(r, "direction"),
            r.title,
            text(r, "sender"),
            text(r, "recipients"),
            text(r, "attachments").map(|a| a.len()),
            text(r, "body_state")
        );
    }
}

#[test]
fn gallery_vault_database_is_read_through_its_disguise() {
    use crate::filesystem::embedded::gallery_vault as gv;
    // The plain database, then the disguise the application puts on it.
    let db = sqlite(
        "CREATE TABLE folder_v1 (_id INTEGER PRIMARY KEY, uuid TEXT, name TEXT);
         CREATE TABLE file_v1 (_id INTEGER PRIMARY KEY, uuid TEXT, name TEXT, folder_id INTEGER, mime_type TEXT, original_path TEXT,
           image_width INTEGER, image_height INTEGER, added_time_utc INTEGER, file_last_modified_time_utc INTEGER, file_size INTEGER);
         CREATE TABLE recycle_bin_v1 (_id INTEGER PRIMARY KEY, file_id INTEGER, delete_time TEXT);
         INSERT INTO folder_v1 VALUES (7, 'f7', 'My Pictures'), (15, 'f15', 'My Secret Folder');
         INSERT INTO file_v1 VALUES (1, '5a000001-0001', 'cat.jpeg', 7, 'image/jpeg', '/storage/emulated/0/Download/cat.jpeg', 668, 900, 1700000000000, 1690000000000, 40000);
         INSERT INTO file_v1 VALUES (2, '42000002-0002', 'dog.jpeg', 15, 'image/jpeg', '/storage/emulated/0/Download/dog.jpeg', 0, 0, 1700000300000, 0, 50000);
         INSERT INTO recycle_bin_v1 VALUES (1, 2, '1700000600000');",
    );
    let disguised = gv::tests_support::disguise(&db);
    let rows = rows_of(
        Kind::GalleryVault,
        "/Dump/data/media/0/.galleryvault_DoNotDelete_1700000000/backup/gv_db.dat",
        disguised,
    );
    assert_eq!(rows.len(), 2);
    let a = &rows[0];
    assert_eq!(a.title.as_deref(), Some("cat.jpeg"));
    assert_eq!(text(a, "folder"), Some("My Pictures"));
    assert_eq!(
        text(a, "original_path"),
        Some("/storage/emulated/0/Download/cat.jpeg")
    );
    assert_eq!(text(a, "added"), Some("2023-11-14 22:13:20"));
    assert_eq!(text(a, "dimensions"), Some("668 x 900"));
    assert_eq!(text(a, "vault_file"), Some("files/5a/5a000001-0001"));
    assert!(text(a, "in_recycle_bin").is_none());
    assert_eq!(text(&rows[1], "folder"), Some("My Secret Folder"));
    assert_eq!(text(&rows[1], "in_recycle_bin"), Some("yes"));
    assert!(text(&rows[1], "dimensions").is_none());
    // Not a disguised file: no rows, an error the caller reports.
    assert!(read(
        Kind::GalleryVault,
        &Input {
            path: "/x/.galleryvault_DoNotDelete_1/backup/gv_db.dat",
            source: Arc::new(BytesSource::new(vec![1, 2, 3])),
            sibling: &|_| None,
        }
    )
    .is_err());
}

#[test]
fn calculator_vault_lists_its_notes_hidden_files_and_history() {
    let db = sqlite(
        "CREATE TABLE Note (note_id INTEGER PRIMARY KEY, note_title TEXT, note_data TEXT, note_date TEXT);
         CREATE TABLE Contact (contact_id INTEGER PRIMARY KEY, contact_name TEXT, contact_number TEXT);
         CREATE TABLE Hide (hide_name TEXT PRIMARY KEY, hide_path TEXT);
         CREATE TABLE File (file_id INTEGER PRIMARY KEY, file_title TEXT, file_path TEXT, file_date TEXT, file_extend TEXT, file_org_path TEXT);
         CREATE TABLE History (history_id INTEGER PRIMARY KEY, history_name TEXT, history_url TEXT, history_image TEXT, history_date TEXT);
         INSERT INTO Note VALUES (1, 'Secret', 'Do not look.', '04-02-2024');
         INSERT INTO Hide VALUES ('0_x.jpeg', '/storage/emulated/0/Download/x.jpeg');
         INSERT INTO History VALUES (1, 'Example', 'https://example.org', NULL, '05-02-2024');",
    );
    let rows = rows_of(
        Kind::CalculatorVault,
        "/data/data/com.calculator.lock.hide.photo.video/databases/note_contact.db",
        db,
    );
    assert_eq!(rows.len(), 3);
    assert_eq!(
        (text(&rows[0], "item"), text(&rows[0], "content")),
        (Some("note"), Some("Do not look."))
    );
    assert_eq!(text(&rows[0], "item_date"), Some("04-02-2024"));
    assert_eq!(text(&rows[1], "item"), Some("hidden file"));
    assert_eq!(
        text(&rows[1], "original_path"),
        Some("/storage/emulated/0/Download/x.jpeg")
    );
    assert_eq!(text(&rows[2], "content"), Some("https://example.org"));
}
