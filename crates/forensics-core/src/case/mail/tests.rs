use std::collections::BTreeMap;

use super::*;
use crate::case::sources::{add_source, NewSource};
use crate::case::Case;
use crate::mail::thunderbird::{Account, Identity};

pub(crate) fn case_with_file() -> (tempfile::TempDir, Case, i64, i64) {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "MAIL", &BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = crate::case::hosts::create_host(conn, "PC").unwrap();
    let source = add_source(
        conn,
        &NewSource {
            host_id: host,
            display_name: "disk.E01",
            backend_kind: "e01_image",
            origin_path: Some("/tmp/disk.E01"),
            ..Default::default()
        },
    )
    .unwrap();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, size_bytes)
         VALUES (?1, 'ntfs:1-1', 'INBOX', '/Users/a/Thunderbird/Profiles/x.default/Mail/pop.x.org/INBOX', 4096)",
        [source],
    )
    .unwrap();
    let file = conn.last_insert_rowid();
    (dir, case, source, file)
}

pub(crate) fn msg(seq: u32, subject: &str, mid: &str, reply: &str, date: &str) -> NewMessage {
    NewMessage {
        offset: u64::from(seq) * 1000,
        length: 900 + u64::from(seq),
        seq,
        summary: Summary {
            subject: subject.into(),
            from_name: "Ann".into(),
            from_addr: "ann@x.org".into(),
            to: "bob@x.org".into(),
            date: Some(date.into()),
            message_id: mid.into(),
            in_reply_to: reply.into(),
            references: if reply.is_empty() {
                vec![]
            } else {
                vec![reply.into()]
            },
            ..Default::default()
        },
        deleted: false,
    }
}

#[test]
fn a_profile_its_accounts_folders_and_files_are_stored_and_replaced() {
    let (_dir, case, source, file) = case_with_file();
    let conn = case.connection();
    let profile = ensure_profile(
        conn,
        source,
        "thunderbird",
        "/Users/a/Thunderbird/Profiles/x.default",
    )
    .unwrap();
    assert_eq!(
        profile,
        ensure_profile(
            conn,
            source,
            "thunderbird",
            "/users/a/thunderbird/profiles/X.default"
        )
        .unwrap(),
        "found again whatever the case of the path"
    );
    // The folders come first (an account made from its storage folder)...
    let account = ensure_account(conn, profile, "pop.x.org").unwrap();
    let inbox = ensure_folder(conn, account, "INBOX", Some(file)).unwrap();
    let sub = ensure_folder(conn, account, "Archives/2025", None).unwrap();
    assert_ne!(inbox, sub);
    assert_eq!(
        sub,
        ensure_folder(conn, account, "archives/2025", None).unwrap()
    );
    // ...then the settings say what the account is.
    let ids = set_accounts(
        conn,
        profile,
        &[Account {
            key: "account1".into(),
            name: "Work".into(),
            kind: "pop3".into(),
            hostname: "pop.x.org".into(),
            server_dir: "pop.x.org".into(),
            store: "mbox".into(),
            identities: vec![Identity {
                email: "ann@x.org".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    )
    .unwrap();
    assert_eq!(
        ids,
        [account],
        "the account the folders made is the one described"
    );
    link_file(conn, profile, Some(account), file, "mailbox").unwrap();
    link_file(conn, profile, Some(account), file, "mailbox").unwrap();
    insert_messages(
        conn,
        source,
        inbox,
        file,
        &[msg(0, "hello", "<1@x>", "", "2024-01-01 10:00:00")],
    )
    .unwrap();

    let t = tree(conn).unwrap();
    assert_eq!(t.len(), 1);
    assert_eq!(
        (
            t[0].accounts[0].name.as_str(),
            t[0].accounts[0].email.as_str()
        ),
        ("Work", "ann@x.org")
    );
    assert_eq!(t[0].accounts[0].messages, 1);
    // Every folder of the case (the Artefacts tree asks for them all at once).
    assert!(!folders(conn, Scope::All).unwrap().is_empty());
    let f = folders(conn, Scope::Account(account)).unwrap();
    assert_eq!(
        f.iter().map(|x| x.path.as_str()).collect::<Vec<_>>(),
        ["Archives", "Archives/2025", "INBOX"]
    );
    assert_eq!(
        f.iter()
            .find(|x| x.path == "INBOX")
            .unwrap()
            .special
            .as_deref(),
        Some("inbox")
    );
    assert_eq!(
        f.iter()
            .find(|x| x.path == "Archives/2025")
            .unwrap()
            .parent_id,
        Some(f.iter().find(|x| x.path == "Archives").unwrap().id)
    );
    assert!(!files(conn, Scope::All).unwrap().is_empty());
    let linked = files(conn, Scope::Profile(profile)).unwrap();
    assert_eq!(linked.len(), 1, "linked once");
    assert!(linked[0].path.ends_with("/INBOX"));
    assert_eq!(
        details(conn, Scope::Account(account)).unwrap()["hostname"],
        "pop.x.org"
    );
    // The file's own statistics: the one message, unread (flags 0), not
    // grouped into a discussion yet.
    let stats = file_stats(conn, Scope::Account(account)).unwrap();
    assert_eq!(stats.len(), 1);
    assert_eq!(
        (
            stats[0].messages,
            stats[0].unread,
            stats[0].deleted,
            stats[0].threads
        ),
        (1, 1, 0, 0)
    );
    assert_eq!(stats[0].folder, "INBOX");
    assert_eq!(stats[0].first.as_deref(), Some("2024-01-01 10:00:00"));
    assert_eq!(file_stats(conn, Scope::All).unwrap().len(), 1);
    // The profile's saved logins reach the account that names the server.
    set_profile_logins(
        conn,
        profile,
        &[
            thunderbird::Login {
                hostname: "pop3://pop.x.org".into(),
                times_used: Some(7),
                last_used: Some("2024-02-02 08:00:00".into()),
                ..Default::default()
            },
            thunderbird::Login {
                hostname: "https://elsewhere.example".into(),
                ..Default::default()
            },
        ],
    )
    .unwrap();
    let d = details(conn, Scope::Account(account)).unwrap();
    assert_eq!(d["logins"].as_array().unwrap().len(), 1);
    assert_eq!(d["logins"][0]["timesUsed"], 7);
    assert_eq!(
        details(conn, Scope::Profile(profile)).unwrap()["data"]["logins"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // A new run replaces everything of the source: the old rows are removed.
    replace_source(conn, source).unwrap();
    assert!(tree(conn).unwrap().is_empty());
    assert!(files(conn, Scope::Profile(profile)).unwrap().is_empty());
    let stored: i64 = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM mail_profile) + (SELECT COUNT(*) FROM mail_message)
                  + (SELECT COUNT(*) FROM mail_file) + (SELECT COUNT(*) FROM mail_folder)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, 0);
    // A new profile is made (an id may be taken again).
    let again = ensure_profile(
        conn,
        source,
        "thunderbird",
        "/Users/a/Thunderbird/Profiles/x.default",
    )
    .unwrap();
    assert!(again > 0);
}

#[test]
fn a_rerun_forgets_what_the_content_index_held_of_the_mail() {
    let (_dir, case, source, _) = case_with_file();
    let conn = case.connection();
    conn.execute(
        "INSERT INTO fulltext_doc (source_id, kind, ref, title, created_on) VALUES (?1, 'mail', '1', 'm', 'now')",
        [source],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO fulltext_run (source_id, kind, through, indexed_on) VALUES (?1, 'mail', 99, 'now')",
        [source],
    )
    .unwrap();
    replace_source(conn, source).unwrap();
    let held: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fulltext_doc WHERE kind = 'mail'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let ran: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fulltext_run WHERE kind = 'mail'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!((held, ran), (0, 0));
}

#[test]
fn saved_logins_are_decrypted_with_the_empty_or_a_given_master_password() {
    use crate::mail::nss::tests::{login_field, material, pbes2};
    let (_dir, case, source, _) = case_with_file();
    let conn = case.connection();
    let profile =
        ensure_profile(conn, source, "thunderbird", "/U/a/Thunderbird/Profiles/x").unwrap();
    let key = [0x42u8; 24];
    let logins = [thunderbird::Login {
        hostname: "imap://imap.x.org".into(),
        encrypted_username: Some(login_field(&key, "jean")),
        encrypted_password: Some(login_field(&key, "s3cr3t-mdp")),
        ..Default::default()
    }];

    // No key read yet: nothing to do.
    set_profile_logins(conn, profile, &logins).unwrap();
    assert_eq!(
        decrypt_logins(conn, profile, &[]).unwrap(),
        LoginsOutcome::Nothing
    );

    // A master password is set: the empty one and a wrong one fail...
    set_profile_key(conn, profile, &material(pbes2, "maitre", &key)).unwrap();
    let wrong = [("case", "autre".to_string())];
    assert_eq!(
        decrypt_logins(conn, profile, &wrong).unwrap(),
        LoginsOutcome::Locked
    );
    let d = details(conn, Scope::Profile(profile)).unwrap();
    assert_eq!(d["data"]["loginsDecryption"]["state"], "locked");
    assert!(d["data"]["logins"][0].get("password").is_none());

    // ...the right one, from the case's secrets, opens them.
    let tried = [
        ("case", "autre".to_string()),
        ("case", "maitre".to_string()),
    ];
    assert_eq!(
        decrypt_logins(conn, profile, &tried).unwrap(),
        LoginsOutcome::Decrypted {
            with: "case",
            fields: 2,
            total: 2
        }
    );
    let d = details(conn, Scope::Profile(profile)).unwrap();
    assert_eq!(d["data"]["logins"][0]["username"], "jean");
    assert_eq!(d["data"]["logins"][0]["password"], "s3cr3t-mdp");
    assert_eq!(d["data"]["loginsDecryption"]["with"], "case");
    // Neither the encrypted blobs nor the key go to the interface.
    assert!(d["data"]["logins"][0].get("encryptedPassword").is_none());
    assert!(d["data"].get("key").is_none());

    // What they held is what joins the case's secrets.
    assert_eq!(profile_passwords(conn, profile).unwrap(), ["s3cr3t-mdp"]);

    // The default (empty) master password needs no help.
    set_profile_key(conn, profile, &material(pbes2, "", &key)).unwrap();
    assert!(matches!(
        decrypt_logins(conn, profile, &[]).unwrap(),
        LoginsOutcome::Decrypted { with: "empty", .. }
    ));
}

#[test]
fn listed_profiles_name_the_matching_folder() {
    let (_dir, case, source, _) = case_with_file();
    let conn = case.connection();
    let p = ensure_profile(
        conn,
        source,
        "thunderbird",
        "/U/a/Thunderbird/Profiles/abc12345.default-release",
    )
    .unwrap();
    let q = ensure_profile(
        conn,
        source,
        "thunderbird",
        "/U/a/Thunderbird/Profiles/zzz99999.other",
    )
    .unwrap();
    name_profiles(
        conn,
        source,
        &[crate::mail::thunderbird::ListedProfile {
            name: "work".into(),
            path: "Profiles/abc12345.default-release".into(),
            is_default: true,
        }],
    )
    .unwrap();
    let t = tree(conn).unwrap();
    assert_eq!(t.iter().find(|x| x.id == p).unwrap().name, "work");
    assert_eq!(t.iter().find(|x| x.id == q).unwrap().name, "zzz99999.other");
}

/// An Apple Mail account has no password of its own: the macOS keychain of the same
/// user holds it, found by the server (and the outgoing one), or -- for an account that
/// names none -- by the user name on a server of the address's domain.
#[test]
fn an_apple_mail_account_gets_its_passwords_from_the_keychain() {
    let (_dir, case, source, _file) = case_with_file();
    let conn = case.connection();
    let profile = ensure_profile(conn, source, "apple_mail", "/Users/admin/Library/Mail").unwrap();
    let ids = set_accounts(
        conn,
        profile,
        &[
            Account {
                key: "A".into(),
                name: "POP".into(),
                kind: "pop3".into(),
                hostname: "pop.mail.example.fr".into(),
                username: "jean".into(),
                server_dir: "A".into(),
                store: "emlx".into(),
                identities: vec![Identity {
                    email: "jean@example.fr".into(),
                    smtp: "smtp.mail.example.fr:587".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            Account {
                // Yahoo-like: names no server.
                key: "B".into(),
                name: "Yahoo".into(),
                kind: "yahoo".into(),
                username: "jean@example.fr".into(),
                server_dir: "B".into(),
                store: "emlx".into(),
                identities: vec![Identity {
                    email: "jean@example.fr".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
    )
    .unwrap();
    let put = |user: &str, item: Value| {
        conn.execute(
            "INSERT INTO windows_artifact (source_id, kind, user_name, data, created_on)
             VALUES (?1, 'macos.keychain', ?2, ?3, '2026-01-01')",
            rusqlite::params![source, user, item.to_string()],
        )
        .unwrap();
    };
    let item = |service: &str, protocol: &str, account: &str, secret: &str| {
        json!({"service": service, "protocol": protocol, "account": account, "secret": secret,
               "kind": "internet", "created": "2020-01-02 03:04:05", "modified": "2021-01-02 03:04:05"})
    };
    put(
        "admin",
        item("pop.mail.example.fr", "pop3", "jean", "s3cret"),
    );
    // The same password twice (a keychain keeps copies): once.
    put(
        "admin",
        item("pop.mail.example.fr", "pop3", "jean", "s3cret"),
    );
    put(
        "admin",
        item("smtp.mail.example.fr", "smtp", "jean", "s3cret"),
    );
    // Another user's keychain, another server, a web password: none of them.
    put(
        "other",
        item("pop.mail.example.fr", "pop3", "jean", "NOT-THIS"),
    );
    put(
        "admin",
        item("pop.elsewhere.org", "pop3", "jean", "NOT-THAT"),
    );
    put("admin", item("example.fr", "htps", "jean", "NOT-WEB"));
    let pop = details(conn, Scope::Account(ids[0])).unwrap();
    let logins = pop["logins"].as_array().unwrap();
    assert_eq!(
        logins
            .iter()
            .map(|l| (
                l["hostname"].as_str().unwrap(),
                l["password"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        [
            ("pop3://pop.mail.example.fr", "s3cret"),
            ("smtp://smtp.mail.example.fr", "s3cret")
        ]
    );
    assert_eq!(logins[0]["from"], "keychain");
    // The account that names no server: its user name on a server of its domain.
    put(
        "admin",
        item("imap.example.fr", "imap", "jean", "imap-pass"),
    );
    let yahoo = details(conn, Scope::Account(ids[1])).unwrap();
    let hosts: Vec<&str> = yahoo["logins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["hostname"].as_str().unwrap())
        .collect();
    assert!(hosts.contains(&"imap://imap.example.fr"), "{hosts:?}");
    assert!(hosts.contains(&"pop3://pop.mail.example.fr"), "{hosts:?}");
    assert!(!hosts.iter().any(|h| h.contains("elsewhere")));
}
