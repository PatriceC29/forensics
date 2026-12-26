use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::ese::fixture::{tagged_database, Cell, FixtureTable};

fn ticks(unix: i64) -> i64 {
    (unix + 11_644_473_600) * 10_000_000
}

fn database() -> Database {
    let store = FixtureTable {
        name: "Store",
        columns: &[
            (256, 4, "00010003"),
            (257, 12, "3001001f"),
            (258, 12, "3003001f"),
        ],
        rows: vec![
            vec![(256, Cell::Int(5)), (257, Cell::Text("Compte Microsoft"))],
            vec![
                (256, Cell::Int(7)),
                (257, Cell::Text("Gmail")),
                (258, Cell::Text("\"renard\" <rene@example.org>")),
            ],
        ],
    };
    let folders = FixtureTable {
        name: "Folders",
        columns: &[
            (256, 4, "00010003"),
            (257, 12, "3001001f"),
            (258, 14, "0e090013"),
        ],
        rows: vec![
            vec![
                (256, Cell::Int(23)),
                (257, Cell::Text("\\")),
                (258, Cell::Int(-1)),
            ],
            vec![
                (256, Cell::Int(24)),
                (257, Cell::Text("IPM.Root")),
                (258, Cell::Int(23)),
            ],
            vec![
                (256, Cell::Int(25)),
                (257, Cell::Text("boîte de réception")),
                (258, Cell::Int(24)),
            ],
            vec![
                (256, Cell::Int(30)),
                (257, Cell::Text("Archives")),
                (258, Cell::Int(25)),
            ],
        ],
    };
    let message = FixtureTable {
        name: "Message",
        columns: &[
            (256, 4, "00010003"),
            (257, 4, "00020003"),
            (258, 14, "0e090013"),
            (259, 12, "0037001f"),
            (260, 12, "003d001f"),
            (261, 12, "0c1a001f"),
            (262, 12, "8279001f"),
            (263, 15, "0e060040"),
            (264, 12, "1030001f"),
            (265, 12, "1031001f"),
            (266, 12, "1032001f"),
            (267, 14, "0e070013"),
            (268, 12, "800c001f"),
            (269, 15, "30080040"),
            (270, 12, "001a001f"),
            (271, 14, "01b00013"),
            (272, 11, "85080041"),
        ],
        rows: vec![
            vec![
                (256, Cell::Int(0)),
                (257, Cell::Int(7)),
                (258, Cell::Int(25)),
                (259, Cell::Text("Bienvenue")),
                (261, Cell::Text("L'équipe Gmail")),
                (262, Cell::Text("mail-noreply@google.com")),
                (263, Cell::Time(ticks(1_700_000_000))),
                (264, Cell::Text("<a@mail.gmail.com>")),
            ],
            vec![
                (256, Cell::Int(5)),
                (257, Cell::Int(7)),
                (258, Cell::Int(30)),
                (259, Cell::Text("ta photo")),
                (260, Cell::Text("RE: ")),
                (263, Cell::Time(ticks(1_700_000_000))),
                (265, Cell::Text("<a@mail.gmail.com>")),
                (266, Cell::Text("<a@mail.gmail.com> <b@mail.gmail.com>")),
                (267, Cell::Int(0x31)),
                (268, Cell::Text("5:3:[Gmail]/Messages envoy&AOk-s")),
                (269, Cell::Time(ticks(1_700_000_087))),
                (270, Cell::Text("IPM.Note")),
                (271, Cell::Int(77)),
            ],
        ],
    };
    let recipient = FixtureTable {
        name: "Recipient",
        columns: &[
            (256, 14, "20040013"),
            (257, 14, "0c150013"),
            (258, 12, "3001001f"),
            (259, 12, "3003001f"),
        ],
        rows: vec![
            vec![
                (256, Cell::Int(5)),
                (257, Cell::Int(0)),
                (258, Cell::Text("renard")),
                (259, Cell::Text("rene@example.org")),
            ],
            vec![
                (256, Cell::Int(5)),
                (257, Cell::Int(1)),
                (258, Cell::Text("jean")),
                (259, Cell::Text("jean@example.org")),
            ],
            vec![
                (256, Cell::Int(5)),
                (257, Cell::Int(2)),
                (258, Cell::Text("marc")),
                (259, Cell::Text("marc@example.org")),
            ],
        ],
    };
    let attachment = FixtureTable {
        name: "Attachment",
        columns: &[
            (256, 14, "20040013"),
            (257, 4, "00010003"),
            (258, 12, "3704001f"),
            (259, 12, "370e001f"),
            (260, 12, "3712001f"),
            (261, 14, "0e200013"),
            (262, 1, "3701000b"),
        ],
        rows: vec![
            vec![
                (256, Cell::Int(5)),
                (257, Cell::Int(2)),
                (258, Cell::Text("photo.jpg")),
                (259, Cell::Text("IMAGE/JPEG")),
                (260, Cell::Text("<image001@x>")),
                (261, Cell::Int(300)),
                (262, Cell::Int(1)),
            ],
            vec![
                (256, Cell::Int(5)),
                (257, Cell::Int(4)),
                (258, Cell::Text("note.txt")),
                (259, Cell::Text("text/plain")),
                (261, Cell::Int(11)),
            ],
            vec![(256, Cell::Int(9)), (257, Cell::Int(6))],
        ],
    };
    let bytes = tagged_database(&[store, folders, message, recipient, attachment]);
    Database::open(Arc::new(BytesSource::new(bytes))).unwrap()
}

#[test]
fn the_accounts_folders_and_messages_of_a_store_are_read() {
    let u = read_unistore(&database()).unwrap();
    // Only the account the messages are in.
    assert_eq!(u.accounts.len(), 1);
    assert_eq!(u.accounts[0].name, "Gmail");
    assert_eq!(u.accounts[0].server_dir, "Gmail");
    assert_eq!(
        u.accounts[0].settings.get("Messages").map(String::as_str),
        Some("2")
    );
    assert_eq!(u.accounts[0].identities[0].email, "rene@example.org");
    assert_eq!(u.accounts[0].identities[0].name, "renard");
    assert_eq!(u.messages.len(), 2);

    let first = &u.messages[0];
    assert_eq!(
        (first.account.as_str(), first.folder.as_str()),
        ("Gmail", "boîte de réception")
    );
    assert_eq!(first.summary.subject, "Bienvenue");
    assert_eq!(first.summary.from_name, "L'équipe Gmail");
    assert_eq!(first.summary.from_addr, "mail-noreply@google.com");
    assert_eq!(first.summary.date.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(first.summary.status, 0);

    // The second: nested folder, subject prefix, sender and recipients from
    // the Recipient table, replies, attachments, read.
    let reply = &u.messages[1];
    assert_eq!(reply.folder, "boîte de réception/Archives");
    assert_eq!(reply.summary.subject, "RE: ta photo");
    assert_eq!(
        (
            reply.summary.from_name.as_str(),
            reply.summary.from_addr.as_str()
        ),
        ("renard", "rene@example.org")
    );
    assert_eq!(reply.summary.to, "jean <jean@example.org>");
    assert_eq!(reply.summary.cc, "marc <marc@example.org>");
    assert_eq!(reply.summary.in_reply_to, "<a@mail.gmail.com>");
    assert_eq!(reply.summary.references.len(), 2);
    assert_eq!(reply.summary.attachments, 2);
    assert_eq!(reply.summary.status, 1);
}

#[test]
fn every_property_of_a_message_is_listed_for_its_headers() {
    let props = message_properties(&database(), 5);
    let get = |k: &str| props.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    assert_eq!(
        get("Message-Flags"),
        Some("0x31 (read, has-attachments, from-me)")
    );
    assert_eq!(get("IMAP-UID"), Some("5"));
    assert_eq!(get("IMAP-Folder-Id"), Some("3"));
    assert_eq!(get("IMAP-Folder"), Some("[Gmail]/Messages envoyés"));
    assert_eq!(get("Message-Class"), Some("IPM.Note"));
    assert_eq!(get("Last-Modified"), Some("2023-11-14 22:14:47 UTC"));
    // A property with no name here is kept under its tag; what the viewer
    // shows itself is not repeated.
    assert_eq!(get("Property-01B00013"), Some("77"));
    assert!(get("Property-0037001F").is_none());
    assert!(message_properties(&database(), 999).is_empty());
    // Modified UTF-7.
    assert_eq!(imap_utf7("a&-b &AOk-"), "a&b é");
    assert_eq!(imap_utf7("sans"), "sans");
}

#[test]
fn the_attachments_of_a_message_become_mime_parts() {
    let db = database();
    let list = attachments_of(&db, 5);
    assert_eq!(list.len(), 2);
    assert_eq!(
        (list[0].name.as_str(), list[0].mime.as_str(), list[0].size),
        ("photo.jpg", "IMAGE/JPEG", 300)
    );
    assert_eq!(
        attachment_file_name(list[1].row_id),
        "00000004000000073701.dat"
    );
    assert!(attachments_of(&db, 0).is_empty());

    let h = Headers {
        subject: "Pièces",
        from_name: "",
        from_addr: "a@x.org",
        to: "",
        cc: "",
        date: None,
        message_id: "",
        extra: &[("Message-Flags".to_string(), "0x1 (read)".to_string())],
    };
    let jpeg = [0xFFu8, 0xD8, 0xFF, 0xE0, 1, 2, 3];
    let m = synthesize(
        &h,
        "<p>corps</p>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
            .as_slice(),
        &[
            Part {
                info: &list[0],
                data: Some(&jpeg),
            },
            Part {
                info: &list[1],
                data: None,
            },
        ],
    );
    let d = crate::mail::message::detail(&m).expect("a readable message");
    assert_eq!(d.attachments.len(), 2);
    assert_eq!(d.attachments[0].name, "photo.jpg");
    // What the app never downloaded says so in the name the list shows.
    assert_eq!(
        d.attachments[1].name,
        "note.txt (not downloaded / non téléchargée)"
    );
    assert!(list[0].downloaded && !list[1].downloaded);
    assert!(d.html.as_deref().is_some_and(|h| h.contains("corps")));
    // The first one carries its bytes, the second (not kept) none.
    assert_eq!(d.attachments[0].size, jpeg.len() as u64);
    assert_eq!(d.attachments[1].size, 0);
}

#[test]
fn files_are_placed_by_their_path() {
    let l = WindowsMail
        .locate(
            "/Users/zoe/AppData/Local/Comms/UnistoreDB/store.vol",
            &HashSet::new(),
        )
        .unwrap();
    assert_eq!(l.role, Role::UnistoreDb);
    assert_eq!(l.profile_root, "/Users/zoe/AppData/Local/Comms");
    for other in [
        "/Users/zoe/AppData/Local/Comms/UnistoreDB/store.jfm",
        "/Users/zoe/AppData/Local/Comms/Unistore/data/3/a/x1013.dat",
        "/Users/zoe/AppData/Local/Comms/store.vol",
    ] {
        assert!(
            WindowsMail.locate(other, &HashSet::new()).is_none(),
            "{other}"
        );
    }
    assert_eq!(body_file_name(0xd), "0000000d000000031013.dat");
    // A row is spelled high nibble, six zeros, low nibble (as on the files).
    assert_eq!(body_file_name(26), "1000000a000000031013.dat");
    assert_eq!(body_file_name(46), "2000000e000000031013.dat");
    assert_eq!(attachment_file_name(19), "10000003000000073701.dat");
    assert!(is_body_path(
        "/U/AppData/Local/Comms/Unistore/data/3/a/00000000000000031013.dat"
    ));
    assert!(!is_body_path(
        "/U/AppData/Local/Comms/Unistore/data/7/a/00000002000000073701.dat"
    ));
    assert!(is_store_path("/U/AppData/Local/Comms/UnistoreDB/store.vol"));
}

#[test]
fn a_message_is_built_from_its_summary_and_its_body() {
    let h = Headers {
        subject: "Réponse à l'appel",
        from_name: "L'équipe",
        from_addr: "a@x.org",
        to: "b@x.org",
        cc: "",
        date: Some("2023-11-14 22:13:20"),
        message_id: "<m@x.org>",
        extra: &[],
    };
    let body: Vec<u8> = "<html><body>Bonjour é</body></html>"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let m = String::from_utf8(synthesize(&h, &body, &[])).unwrap();
    assert!(m.contains("From: L'équipe <a@x.org>\r\n"));
    assert!(m.contains("Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n"));
    assert!(m.contains("Subject: Réponse à l'appel\r\n"));
    assert!(m.contains("Content-Type: text/html; charset=utf-8"));
    assert!(m.ends_with("<html><body>Bonjour é</body></html>"));
    // The viewer's parser reads it as a message.
    let d = crate::mail::message::detail(m.as_bytes()).expect("a readable message");
    let subject = d
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("subject"));
    assert_eq!(subject.map(|h| h.value.as_str()), Some("Réponse à l'appel"));
    // No body file: the headers and a note.
    let none = String::from_utf8(synthesize(&h, &[], &[])).unwrap();
    assert!(none.contains("text/plain") && none.contains("not kept"));
    // A byte-order mark and an odd length do not matter.
    let with_bom = [&[0xFF, 0xFE][..], &body[..]].concat();
    assert!(String::from_utf8(synthesize(&h, &with_bom, &[]))
        .unwrap()
        .ends_with("</html>"));
    let _ = synthesize(&h, &[0x41], &[]);
}

/// `FORENSICS_UNISTORE=<store.vol>`: what is read of a real database.
#[test]
#[ignore]
fn real_store_reads() {
    let Ok(path) = std::env::var("FORENSICS_UNISTORE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let db = Database::open(src).unwrap();
    for row in [0, 5] {
        for (k, v) in message_properties(&db, row) {
            println!("props[{row}] {k}: {v}");
        }
    }
    let u = read_unistore(&db).unwrap();
    for a in &u.accounts {
        println!("account {:?} {:?}", a.name, a.identities[0].email);
    }
    for m in &u.messages {
        println!(
            "{:>3} {:<28} {:<20} {:?} -> {:?} {:?} att {} flags {} body {}",
            m.row_id,
            m.folder,
            m.summary.date.as_deref().unwrap_or("-"),
            m.summary.from_addr,
            m.summary.to,
            m.summary.subject,
            m.summary.attachments,
            m.summary.status,
            body_file_name(m.row_id),
        );
    }
}
