use super::*;
use crate::datasource::memory::BytesSource;

fn store() -> Arc<dyn DataSource> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE ZMESSAGE (Z_PK INTEGER PRIMARY KEY, ZFLAGS INTEGER, ZUNREAD INTEGER, ZSIZE INTEGER, ZTIME TIMESTAMP, ZBODY VARCHAR, ZMESSAGEID VARCHAR, ZTITLE BLOB, ZSENDER BLOB, ZTOLIST BLOB, ZCCLIST BLOB, ZBCCLIST BLOB);
         CREATE TABLE ZATTACHMENT (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZFILESIZE INTEGER, ZFILENAME BLOB, ZMIMETYPE BLOB);
         INSERT INTO ZMESSAGE VALUES (1, 1, 0, 1090, 726942216.0, '-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----', 'M1', X'00', X'00', NULL, NULL, NULL);
         INSERT INTO ZMESSAGE VALUES (2, 2, 0, 900, 726944000.0, NULL, 'M2', NULL, NULL, NULL, NULL, NULL);
         INSERT INTO ZATTACHMENT VALUES (1, 1, 2407568, X'00', X'00');",
    )
    .unwrap();
    drop(con);
    Arc::new(BytesSource::new(std::fs::read(&path).unwrap()))
}

#[test]
fn without_the_main_key_the_messages_are_listed_locked() {
    let path = "/x/filesystem2/mobile/Containers/Shared/AppGroup/U/ProtonMail.sqlite";
    let none = |_: &str| -> Option<Arc<dyn DataSource>> { None };
    let input = Input {
        path,
        source: store(),
        sibling: &none,
    };
    let rows = read(&input).unwrap();
    assert_eq!(rows.len(), 2);
    let first = &rows[0];
    assert_eq!(first.kind, "ios.proton_mail");
    assert_eq!(first.occurred.as_deref(), Some("2024-01-14 16:23:36"));
    let get = |r: &NewArtifact, k: &str| r.data.get(k).map(|v| v.to_string());
    assert_eq!(get(first, "direction").as_deref(), Some("\"received\""));
    assert!(get(first, "body_state")
        .unwrap()
        .contains("main key is not in the case"));
    assert!(get(first, "attachments")
        .unwrap()
        .contains("(locked), 2407568 bytes"));
    assert_eq!(get(&rows[1], "direction").as_deref(), Some("\"sent\""));
    assert!(get(&rows[1], "body_state")
        .unwrap()
        .contains("not downloaded"));
}

#[test]
fn the_keychain_is_looked_for_beside_the_extraction() {
    let p =
        keychain_paths("/Ext/filesystem2/mobile/Containers/Shared/AppGroup/U/ProtonMail.sqlite");
    assert_eq!(p[0], "/Ext/extra/KeychainDump/backup_keychain_v2.plist");
    assert!(p.iter().any(|x| x.starts_with("/_Backup/")));
    assert!(is_store(
        "/x/containers/shared/appgroup/u/protonmail.sqlite"
    ));
    assert!(!is_store(
        "/x/containers/data/application/u/protonmail.sqlite"
    ));
    assert_eq!(
        people(Some(
            r#"[{"Address":"a@example.org","Name":"A"},{"Address":"b@example.org","Name":""}]"#
                .into()
        ))
        .as_deref(),
        Some("A <a@example.org>, b@example.org")
    );
    assert_eq!(
        people(Some(
            r#"{"Address":"c@example.org","Name":"c@example.org"}"#.into()
        ))
        .as_deref(),
        Some("c@example.org")
    );
}

/// The real store (`FORENSICS_PROTON_GROUP`: the app group's folder; `FORENSICS_PROTON_KEYCHAIN`: the
/// Cellebrite keychain): every message, opened.
#[test]
#[ignore]
fn real_ios_proton() {
    let (Ok(group), Ok(chain)) = (
        std::env::var("FORENSICS_PROTON_GROUP"),
        std::env::var("FORENSICS_PROTON_KEYCHAIN"),
    ) else {
        return;
    };
    let open = |p: &str| -> Option<Arc<dyn DataSource>> {
        let real = if p.ends_with("backup_keychain_v2.plist") {
            chain.clone()
        } else if let Some(rest) = p.strip_prefix("/X/filesystem2/G/") {
            format!("{group}/{rest}")
        } else {
            return None;
        };
        Some(Arc::new(BytesSource::new(std::fs::read(real).ok()?)))
    };
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        if name.starts_with('/') {
            open(name)
        } else {
            open(&format!("/X/filesystem2/G/{name}"))
        }
    };
    let input = Input {
        path: "/X/filesystem2/G/ProtonMail.sqlite",
        source: Arc::new(BytesSource::new(
            std::fs::read(format!("{group}/ProtonMail.sqlite")).unwrap(),
        )),
        sibling: &sibling,
    };
    // The test's paths: `/X/filesystem2/G/...` for the group, `/X/extra/...` for the keychain.
    let rows = read(&input).unwrap();
    for r in &rows {
        println!(
            "{:?} {:?} | {:?} | {:?} | {:?}",
            r.occurred,
            r.data.get("subject"),
            r.data.get("sender"),
            r.data
                .get("body")
                .map(|b| b.to_string().chars().take(100).collect::<String>()),
            r.data.get("attachments")
        );
    }
}
