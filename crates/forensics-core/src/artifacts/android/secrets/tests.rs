use super::super::{identify, read, Kind};
use super::*;

const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn file() -> Vec<u8> {
    serde_json::json!([
        {
            "app": NETWORK, "script_title": "Network", "user_id": 0,
            "script_output": [{"payload": {"Diagnostics": KEY}}],
        },
        {
            "app": "com.example.vault", "script_title": "Vault", "user_id": 10,
            "script_output": [
                {"payload": {"Keys": {"a": KEY, "b": null}, "pin": "2468"}},
                {"error": "nothing here"},
            ],
        },
    ])
    .to_string()
    .into_bytes()
}

fn data<'a>(a: &'a NewArtifact, k: &str) -> Option<&'a str> {
    a.data.get(k)?.as_str()
}

fn source(bytes: Vec<u8>) -> Arc<dyn DataSource> {
    Arc::new(BytesSource::new(bytes))
}

#[test]
fn every_secret_of_an_extraction_is_a_row() {
    let path = "/extra/Secrets/secrets.json";
    assert_eq!(identify(path), Some(Kind::Secrets));
    let input = |bytes| Input {
        path,
        source: source(bytes),
        sibling: &|_| None,
    };
    let rows = read(Kind::Secrets, &input(file())).unwrap();
    let said: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                data(r, "application").unwrap(),
                data(r, "name").unwrap(),
                // A key is not among the passwords the case tries.
                (data(r, "secret"), data(r, "secret_data")),
                r.user.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            (NETWORK, "Diagnostics", (None, Some(KEY)), Some("0")),
            (
                "com.example.vault",
                "Keys / a",
                (None, Some(KEY)),
                Some("10")
            ),
            ("com.example.vault", "pin", (Some("2468"), None), Some("10")),
        ]
    );
    assert_eq!(data(&rows[2], "description"), Some("Vault"));
    assert_eq!(
        rows[2].origin_locator.as_deref(),
        Some("10 / com.example.vault / Vault / pin")
    );
    // Another application's file of that name.
    assert_eq!(identify("/data/data/com.example/files/secrets.json"), None);
    for other in [&b"{}"[..], b"not json"] {
        assert!(read(Kind::Secrets, &input(other.to_vec())).is_err());
    }
    // The tool took nothing: no secret, no error.
    for nothing in [&b"[]"[..], b"", b"\n"] {
        assert!(read(Kind::Secrets, &input(nothing.to_vec()))
            .unwrap()
            .is_empty());
    }
}

/// The rows of an extraction whose application `app` gave `payloads`.
fn listed(app: &str, payloads: &[Json]) -> Vec<NewArtifact> {
    let outputs: Vec<Json> = payloads
        .iter()
        .map(|p| serde_json::json!({ "payload": p }))
        .collect();
    let doc = serde_json::json!([{"app": app, "script_title": "S", "user_id": 0, "script_output": outputs}]);
    let input = Input {
        path: "/extra/Secrets/secrets.json",
        source: source(doc.to_string().into_bytes()),
        sibling: &|_| None,
    };
    read(Kind::Secrets, &input).unwrap()
}

/// What a secret is called tells a key from a password, before what it looks like.
#[test]
fn a_name_tells_a_key_from_a_password() {
    let rows = listed(
        "com.example",
        &[
            serde_json::json!({"BackupKeys": {"com.example.one": "AQIDBAUGBwgJCgsMDQ4PEA=="}}),
            serde_json::json!({"password": KEY, "KeyPassphrase": "abc", "token": "def"}),
        ],
    );
    let of = |name: &str| rows.iter().find(|r| data(r, "name") == Some(name)).unwrap();
    assert!(data(of("BackupKeys / com.example.one"), "secret").is_none());
    assert_eq!(data(of("password"), "secret"), Some(KEY));
    assert_eq!(data(of("KeyPassphrase"), "secret"), Some("abc"));
    assert_eq!(data(of("token"), "secret"), Some("def"));
}

/// Two secrets of one name are two rows a tag tells apart, and no name is copied whole into each of its values.
#[test]
fn homonyms_stay_apart_and_long_names_are_cut() {
    let twice = serde_json::json!({"pin": ["1234", "5678"]});
    let rows = listed("com.example", &[twice]);
    assert_ne!(rows[0].origin_locator, rows[1].origin_locator);
    let long = "x".repeat(4 * MAX_NAME);
    let rows = listed(&long, &[serde_json::json!({ &long: {"a": "1", "b": "2"} })]);
    assert_eq!(rows.len(), 2);
    for r in &rows {
        assert!(data(r, "application").unwrap().len() < 2 * MAX_NAME);
        assert!(data(r, "name").unwrap().len() < 2 * MAX_NAME);
    }
    assert_ne!(rows[0].origin_locator, rows[1].origin_locator);
}

/// The key of the database's own user is tried first, each once, from the extraction the file is of.
#[test]
fn the_right_key_is_found_among_others() {
    let key = crate::search::parse_hex_pattern(KEY).unwrap();
    let sql = "CREATE TABLE RadioHistoryLocal(id INTEGER PRIMARY KEY, cpTimestamp INTEGER);
        INSERT INTO RadioHistoryLocal VALUES(1,77),(2,77);";
    let sealed = Cipher::sealed_v3_for_tests(sql, &key, ROUNDS);
    let script = |user: i64, value: &str| {
        serde_json::json!({"app": NETWORK, "user_id": user,
            "script_output": [{"payload": {"Diagnostics": value}}]})
    };
    let mut scripts: Vec<Json> = (0..MAX_KEYS as u8)
        .map(|n| script(0, &format!("{n:02x}").repeat(32)))
        .collect();
    scripts.push(script(10, KEY));
    let file = serde_json::to_vec(&scripts).unwrap();
    let path = "/cases/Dump/phone/Dump/data/user/10/com.samsung.android.networkdiagnostic/databases/NetworkDiagnostic_Database_Secure";
    let rows = network(&Input {
        path,
        source: source(sealed),
        sibling: &|p| {
            (p == "/cases/Dump/phone/extra/Secrets/secrets.json").then(|| source(file.clone()))
        },
    })
    .unwrap();
    // Two measurements that say the same are still two.
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].origin_locator, rows[1].origin_locator);
}

#[test]
fn a_cell_that_is_cut_says_so() {
    let row = Row::from_pairs(vec![
        ("note", Value::Text("a".repeat(MAX_VALUE + 1))),
        ("cells", Value::Blob(vec![0xff; MAX_VALUE])),
    ]);
    let shown = other_columns(&row, &[]).unwrap();
    assert!(shown.contains("… (4097 characters)"));
    assert!(shown.ends_with("… (4096 bytes)"));
}

/// The tables as the application makes them, with invented measurements.
#[test]
fn samsungs_measurements_are_opened_with_the_extractions_secret() {
    let sql = "
        CREATE TABLE WifiMeasurementBasicLocal (model TEXT NOT NULL, timeStamp INTEGER NOT NULL, mcc INTEGER NOT NULL,
          cellInformation BLOB NOT NULL, latitude REAL, longitude REAL, accuracy REAL, provider TEXT, PRIMARY KEY(timeStamp));
        CREATE TABLE WifiBundleForWifiLocal (defaultKey INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, parentTimeStamp INTEGER NOT NULL,
          ssid TEXT NOT NULL, macAddress TEXT NOT NULL, frequency INTEGER NOT NULL, rssi INTEGER NOT NULL, isConnected INTEGER NOT NULL);
        CREATE TABLE BleBundleLocal (defaultKey INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, parentTimeStamp INTEGER NOT NULL,
          name TEXT NOT NULL, macAddress TEXT NOT NULL, rssi INTEGER NOT NULL);
        CREATE TABLE RadioHistoryLocal (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, cpTimestamp INTEGER NOT NULL,
          locationTime INTEGER NOT NULL, latitude REAL, longitude REAL);
        INSERT INTO WifiMeasurementBasicLocal VALUES ('SM-X', 1767323045123, 208, x'ff01', 48.5, 2.25, 12.0, 'fused');
        INSERT INTO WifiBundleForWifiLocal VALUES (1, 1767323045123, 'home', '02:00:00:00:00:01', 2412, -50, 1);
        INSERT INTO BleBundleLocal VALUES (1, 1767323045123, 'watch', '02:00:00:00:00:02', -70);
        INSERT INTO RadioHistoryLocal VALUES (1, 77, 1767323045123, NULL, NULL);";
    let key = crate::search::parse_hex_pattern(KEY).unwrap();
    let sealed = Cipher::sealed_v3_for_tests(sql, &key, ROUNDS);
    let path = "/Dump/data/data/com.samsung.android.networkdiagnostic/databases/NetworkDiagnostic_Database_Secure";
    assert_eq!(identify(path), Some(Kind::NetworkDiagnostics));
    let with = |sibling: &dyn Fn(&str) -> Option<Arc<dyn DataSource>>| {
        let source = source(sealed.clone());
        read(
            Kind::NetworkDiagnostics,
            &Input {
                path,
                source,
                sibling,
            },
        )
    };
    let rows = with(&|p| (p == "/extra/Secrets/secrets.json").then(|| source(file()))).unwrap();
    assert_eq!(rows.len(), 2);
    let wifi = &rows[0];
    assert_eq!(wifi.occurred.as_deref(), Some("2026-01-02 03:04:05"));
    assert_eq!(wifi.title.as_deref(), Some("48.500000, 2.250000"));
    assert_eq!(data(wifi, "source"), Some("WifiMeasurementBasicLocal"));
    assert_eq!(
        data(wifi, "nearby"),
        Some("home, 02:00:00:00:00:01, -50 dBm, connected\nwatch, 02:00:00:00:00:02, -70 dBm")
    );
    assert_eq!(
        data(wifi, "attributes"),
        Some("model: SM-X\nmcc: 208\ncellInformation: ff01\naccuracy: 12\nprovider: fused")
    );
    // The modem's own clock is no date.
    let radio = &rows[1];
    assert_eq!(radio.occurred, None);
    assert_eq!(
        data(radio, "attributes"),
        Some("cpTimestamp: 77\nlocationTime: 2026-01-02 03:04:05 UTC")
    );
    // Without the secret, that is what is said.
    assert!(with(&|_| None).unwrap_err().contains("no key"));
}
