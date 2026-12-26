use super::*;

fn at(path: &str) -> Option<Located> {
    AppleMail.locate(path, &HashSet::new())
}

const MAIL: &str = "/Users/claire/Library/Mail";
const ACCOUNT: &str = "40000004-0000-4000-8000-000000000004";

#[test]
fn files_are_placed_by_their_path() {
    let eml = format!(
        "{MAIL}/V8/{ACCOUNT}/INBOX.mbox/50000005-0000-4000-8000-000000000005/Data/Messages/17.emlx"
    );
    let l = at(&eml).unwrap();
    assert_eq!(
        (l.client, l.role, l.server_dir.as_str(), l.folder.as_str()),
        ("apple_mail", Role::MaildirMessage, ACCOUNT, "INBOX")
    );
    assert_eq!(l.profile_root, MAIL);
    // Partial messages, big mailboxes' digit folders, nested mailboxes.
    for p in [
        format!("{MAIL}/V8/{ACCOUNT}/Sent.mbox/G/Data/Messages/24.partial.emlx"),
        format!("{MAIL}/V10/{ACCOUNT}/Sent.mbox/G/Data/3/2/1/Messages/123456.emlx"),
    ] {
        assert_eq!(at(&p).unwrap().role, Role::MaildirMessage, "{p}");
    }
    let nested = format!("{MAIL}/V8/{ACCOUNT}/[Gmail].mbox/All Mail.mbox/G/Data/Messages/9.emlx");
    assert_eq!(at(&nested).unwrap().folder, "[Gmail]/All Mail");
    // A volume mounted at another place, and Windows' backslashes in a host path.
    assert!(at(&format!(
        "/Volumes/Mac/Users/a/Library/Mail/V9/{ACCOUNT}/Drafts.mbox/G/Data/Messages/1.emlx"
    ))
    .is_some());
    // The index, the property lists and the account database are kept, not messages.
    for (p, server) in [
        (format!("{MAIL}/V8/MailData/Envelope Index"), ""),
        (format!("{MAIL}/V8/MailData/Envelope Index-wal"), ""),
        (format!("{MAIL}/V8/MailData/VIPMailboxes.plist"), ""),
        (format!("{MAIL}/PersistenceInfo.plist"), ""),
        (format!("{MAIL}/V8/{ACCOUNT}/.mboxCache.plist"), ACCOUNT),
    ] {
        let l = at(&p).unwrap_or_else(|| panic!("{p}"));
        assert_eq!(
            (l.role, l.server_dir.as_str()),
            (Role::MessageStore, server),
            "{p}"
        );
    }
    // A folder's own file proves the folder, nested ones included.
    let info = at(&format!(
        "{MAIL}/V8/{ACCOUNT}/[Gmail].mbox/All Mail.mbox/Info.plist"
    ))
    .unwrap();
    assert_eq!(
        (info.role, info.folder.as_str()),
        (Role::FolderInfo, "[Gmail]/All Mail")
    );
    let accounts = at("/Users/claire/Library/Accounts/Accounts4.sqlite").unwrap();
    assert_eq!(
        (accounts.role, accounts.profile_root.as_str()),
        (Role::Settings, MAIL)
    );
    // Not mail: a copy of the account database, a resource fork, an attachment, a
    // message with no mailbox, Mail's own application, another client's folder.
    for no in [
        "/Users/claire/Library/Accounts/VerifiedBackup/Accounts4.sqlite".to_string(),
        format!("{MAIL}/V8/{ACCOUNT}/INBOX.mbox/G/Data/Messages/17.emlx/:rsrc"),
        format!("{MAIL}/V8/{ACCOUNT}/INBOX.mbox/G/Data/Attachments/3/2/Facture.jpg"),
        format!("{MAIL}/V8/{ACCOUNT}/G/Data/Messages/1.emlx"),
        format!("{MAIL}/V8/{ACCOUNT}/INBOX.mbox/G/Data/Messages/1.emlxpart"),
        "/System/Applications/Mail.app/Contents/Info.plist".to_string(),
        "/Users/a/Documents/Mail/x.emlx".to_string(),
    ] {
        assert!(at(&no).is_none(), "{no}");
    }
    // Thunderbird does not take the files of Apple's `Mail` folder.
    let t = crate::mail::thunderbird::Thunderbird;
    assert!(t.locate(&eml, &HashSet::new()).is_none());
}

fn emlx(message: &str, plist: &str) -> Vec<u8> {
    format!("{}     \n{message}{plist}", message.len()).into_bytes()
}

const PLIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\
    <key>date-received</key>\n<integer>1600000000</integer>\n\
    <key>flags</key>\n<integer>8590195713</integer>\n</dict>\n</plist>\n";

#[test]
fn an_emlx_gives_its_message_its_flags_and_its_date() {
    let message = "From: a@example.org\r\nSubject: Hello\r\n\r\nBody\r\n";
    let bytes = emlx(message, PLIST);
    let e = parse_emlx(&bytes).unwrap();
    assert_eq!(&bytes[e.offset..e.offset + e.length], message.as_bytes());
    // 8 590 195 713: read, and the bits Apple sets for the rest.
    assert_eq!((e.flags, e.received), (8_590_195_713, Some(1_600_000_000)));
    assert_eq!(e.received_text().as_deref(), Some("2020-09-13 12:26:40"));
    assert_eq!(status(e.flags), flags::READ);
    // Deleted (2), answered (4), flagged (16), forwarded (256).
    assert_eq!(
        status(1 << 1 | 1 << 2 | 1 << 4 | 1 << 8),
        flags::IMAP_DELETED | flags::REPLIED | flags::MARKED | flags::FORWARDED
    );
    // No property list, or a file cut inside its message.
    assert_eq!(parse_emlx(&emlx(message, "")).unwrap().flags, 0);
    let cut = parse_emlx(&bytes[..20]).unwrap();
    assert_eq!(cut.offset + cut.length, 20);
    // Not an emlx.
    assert!(parse_emlx(b"From: a@example.org\r\n\r\nx").is_none());
    assert!(parse_emlx(b"").is_none());
}

#[test]
fn a_damaged_emlx_never_panics() {
    let base = emlx("Subject: x\r\n\r\nbody\r\n", PLIST);
    let mut seed = 7u32;
    for _ in 0..200 {
        let mut b = base.clone();
        for _ in 0..4 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed as usize >> 4) % b.len();
            b[at] ^= (seed >> 3) as u8 | 1;
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        b.truncate(b.len() - (seed as usize >> 8) % (b.len() / 2));
        let _ = parse_emlx(&b);
    }
}

/// A keyed archive (`NSKeyedArchiver`) of `root`, as the account database stores a value.
fn archive(objects: Vec<plist::Value>, root: u64) -> Vec<u8> {
    use plist::{Dictionary, Value};
    let mut top = Dictionary::new();
    top.insert("root".into(), Value::Uid(plist::Uid::new(root)));
    let mut d = Dictionary::new();
    d.insert("$archiver".into(), "NSKeyedArchiver".into());
    d.insert("$objects".into(), Value::Array(objects));
    d.insert("$top".into(), Value::Dictionary(top));
    d.insert("$version".into(), Value::Integer(100_000.into()));
    let mut out = Vec::new();
    Value::Dictionary(d).to_writer_binary(&mut out).unwrap();
    out
}

fn string(s: &str) -> Vec<u8> {
    archive(vec!["$null".into(), s.into()], 1)
}

#[test]
fn the_account_database_gives_the_mail_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Accounts4.sqlite");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE ZACCOUNTTYPE (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER VARCHAR);
         CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPE INTEGER, ZACCOUNTDESCRIPTION VARCHAR,
            ZUSERNAME VARCHAR, ZIDENTIFIER VARCHAR, ZOWNINGBUNDLEID VARCHAR);
         CREATE TABLE ZACCOUNTPROPERTY (Z_PK INTEGER PRIMARY KEY, ZOWNER INTEGER, ZKEY VARCHAR, ZVALUE BLOB);
         INSERT INTO ZACCOUNTTYPE VALUES (36, 'com.apple.account.IMAP'), (40, 'com.apple.account.SMTP'),
            (43, 'com.apple.account.OnMyDevice'), (46, 'com.apple.account.iTunesStore'),
            (47, 'com.apple.account.POP'), (48, 'com.apple.account.AppleID');
         INSERT INTO ZACCOUNT VALUES
            (2, 43, 'Sur mon Mac', NULL, '20000002', 'com.apple.mail'),
            (3, 40, 'Hotmail', 'jean@example.org', '30000003', 'com.apple.mail'),
            (4, 36, 'Hotmail', 'jean@example.org', '40000004', 'com.apple.mail'),
            (1, 46, NULL, 'local', '10000001', 'itunescloudd'),
            -- A Mac that inherited its accounts from an older system: Mail does not own them.
            (5, 47, 'contact@example.org', 'contact@example.org', '10000005', 'internetAccountsMigrator'),
            -- A shadow of an IMAP account, with nothing of its own; and an Apple ID.
            (6, 36, NULL, NULL, '60000006', 'com.apple.accounts.accountsd'),
            (7, 48, NULL, 'jean@example.org', '70000007', 'com.apple.accounts.accountsd');",
    )
    .unwrap();
    let put = |owner: i64, key: &str, value: Vec<u8>| {
        conn.execute(
            "INSERT INTO ZACCOUNTPROPERTY (ZOWNER, ZKEY, ZVALUE) VALUES (?1, ?2, ?3)",
            rusqlite::params![owner, key, value],
        )
        .unwrap();
    };
    put(4, "Hostname", string("imap-mail.example.org"));
    put(
        4,
        "PortNumber",
        archive(vec!["$null".into(), plist::Value::Integer(993.into())], 1),
    );
    put(
        4,
        "SSLEnabled",
        archive(vec!["$null".into(), true.into()], 1),
    );
    put(4, "IdentityEmailAddress", string("jean@example.org"));
    put(4, "ACPropertyFullName", string("Jean Dupont"));
    put(4, "SendingAccountIdentifier", string("30000003"));
    put(3, "Hostname", string("smtp.example.org"));
    put(
        3,
        "PortNumber",
        archive(vec!["$null".into(), plist::Value::Integer(587.into())], 1),
    );
    drop(conn);
    let db = Database::open(
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(&path).unwrap(),
        )),
        None,
    )
    .unwrap();
    let list = {
        let mut l = accounts(&db);
        l.sort_by(|a, b| a.server_dir.cmp(&b.server_dir));
        l
    };
    // The outgoing server, the store's own account, a shadow and an Apple ID are no
    // mailbox; a POP account that Mail does not own is one.
    assert_eq!(list.len(), 3);
    assert_eq!(
        (
            list[0].server_dir.as_str(),
            list[0].name.as_str(),
            list[0].kind.as_str()
        ),
        ("10000005", "contact@example.org", "pop3")
    );
    let local = &list[1];
    assert_eq!(
        (
            local.server_dir.as_str(),
            local.name.as_str(),
            local.kind.as_str()
        ),
        ("20000002", "Sur mon Mac", "none")
    );
    let imap = &list[2];
    assert_eq!(
        (
            imap.server_dir.as_str(),
            imap.name.as_str(),
            imap.kind.as_str()
        ),
        ("40000004", "Hotmail", "imap")
    );
    assert_eq!(
        (
            imap.hostname.as_str(),
            imap.port,
            imap.security.as_str(),
            imap.username.as_str()
        ),
        (
            "imap-mail.example.org",
            Some(993),
            "ssl",
            "jean@example.org"
        )
    );
    assert_eq!(imap.store, "emlx");
    let id = &imap.identities[0];
    assert_eq!(
        (id.email.as_str(), id.name.as_str(), id.smtp.as_str()),
        ("jean@example.org", "Jean Dupont", "smtp.example.org:587")
    );
}

/// Apple's partial message: the attachment's part is there, its body empty.
const PARTIAL: &str = "From: a@example.org\nSubject: Photo\nMIME-Version: 1.0\n\
Content-Type: multipart/alternative; boundary=\"AAA\"\n\n--AAA\nContent-Type: text/plain\n\nHello\n\
--AAA\nContent-Type: multipart/related; boundary=\"BBB\"\n\n--BBB\nContent-Type: text/html\n\n<p>Hello</p>\n\
--BBB\nContent-Transfer-Encoding: base64\nContent-Disposition: inline;\n\tfilename=\"Facture.jpg\"\n\
Content-Type: image/jpeg;\n\tname=\"Facture.jpg\"\nX-Apple-Content-Length: 5\n\n\n--BBB--\n\n--AAA--\n";

#[test]
fn a_partial_message_gets_its_attachments_back() {
    assert_eq!(
        attachments_dir("/U/Mail/V8/A/INBOX.mbox/G/Data/Messages/24.partial.emlx").as_deref(),
        Some("/U/Mail/V8/A/INBOX.mbox/G/Data/Attachments/24")
    );
    assert_eq!(attachments_dir("/U/Messages/24.emlx"), None);
    let asked = std::cell::RefCell::new(Vec::new());
    let file = |part: &str, name: &str| {
        asked.borrow_mut().push(format!("{part}/{name}"));
        (part == "2.2" && name == "Facture.jpg").then(|| b"\xFF\xD8hey".to_vec())
    };
    let whole = complete(PARTIAL.as_bytes(), &file).unwrap();
    assert_eq!(asked.into_inner(), ["2.2/Facture.jpg"]);
    let parts = crate::mail::message::attachment_list(&whole);
    assert_eq!(parts.len(), 1);
    let (name, mime, data) = crate::mail::message::attachment_bytes(&whole, 0).unwrap();
    assert_eq!(
        (name.as_str(), mime.as_str()),
        ("Facture.jpg", "image/jpeg")
    );
    assert_eq!(data, b"\xFF\xD8hey");
    // The text is still there; nothing found, nothing changed.
    assert!(String::from_utf8_lossy(&whole).contains("<p>Hello</p>"));
    assert!(complete(PARTIAL.as_bytes(), &|_, _| None).is_none());
    // A complete message (its attachment has a body) is left alone.
    assert!(complete(&whole, &|_, _| Some(b"x".to_vec())).is_none());
    assert!(complete(b"", &|_, _| Some(b"x".to_vec())).is_none());
}

/// `FORENSICS_APPLE_MAIL=<a Data folder with Messages and Attachments>`: every
/// partial message's attachments put back, checked against the files themselves.
#[test]
#[ignore]
fn real_partial_messages_get_their_attachments_back() {
    let Ok(dir) = std::env::var("FORENSICS_APPLE_MAIL") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let mut checked = 0;
    for entry in std::fs::read_dir(dir.join("Messages")).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = name.strip_suffix(".partial.emlx") else {
            continue;
        };
        let bytes = std::fs::read(entry.path()).unwrap();
        let e = parse_emlx(&bytes).unwrap();
        let message = &bytes[e.offset..e.offset + e.length];
        let read = |part: &str, file: &str| {
            std::fs::read(dir.join("Attachments").join(id).join(part).join(file)).ok()
        };
        let before = crate::mail::message::attachment_list(message);
        match complete(message, &read) {
            Some(full) => {
                let after = crate::mail::message::attachment_list(&full);
                assert_eq!(before.len(), after.len(), "{name}");
                for (i, was) in before.iter().enumerate() {
                    let (n, _, data) =
                        crate::mail::message::attachment_bytes(&full, i as u32).unwrap();
                    println!("{name}: {n} {} bytes (was {})", data.len(), was.size);
                    assert!(!data.is_empty());
                    checked += 1;
                }
            }
            None => println!(
                "{name}: nothing to put back ({} attachment(s))",
                before.len()
            ),
        }
    }
    println!("{checked} attachments put back");
}

// --- Envelope Index --------------------------------------------------------------

use crate::sqlite::Database;
use std::sync::Arc;

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Envelope Index");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    let bytes = std::fs::read(path).unwrap();
    Database::open(
        Arc::new(crate::datasource::memory::BytesSource::new(bytes)),
        None,
    )
    .unwrap()
}

#[test]
fn a_mailbox_url_gives_its_account_and_its_path() {
    use index::split_url;
    let (a, p) = split_url("imap://40000004-0000-4000-8000-000000000004/INBOX");
    assert_eq!((a.as_str(), p.as_str()), (ACCOUNT, "INBOX"));
    // Nested mailboxes keep their `/`, a name is un-escaped, an old user@ is dropped.
    let (a, p) = split_url("imap://ann%40x.org@mail.x.org/%5BGmail%5D/All%20Mail");
    assert_eq!((a.as_str(), p.as_str()), ("mail.x.org", "[Gmail]/All Mail"));
    assert_eq!(split_url("local://U/Sent"), ("U".into(), "Sent".into()));
    // Damaged escapes stay as they are.
    assert_eq!(split_url("imap://U/a%zz%4").1, "a%zz%4");
    assert_eq!(split_url(""), (String::new(), String::new()));
}

#[test]
fn the_index_of_a_version_6_profile_is_read_as_one_of_version_8() {
    // V6 (macOS 10.14): `attachments(message_id, name)`, no `snippet` text, no `message_global_data`.
    let db = database(
        "CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT);
         CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, subject TEXT, normalized_subject TEXT);
         CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, url TEXT);
         CREATE TABLE messages (ROWID INTEGER PRIMARY KEY, sender INTEGER, subject_prefix TEXT, subject INTEGER,
            date_sent INTEGER, date_received INTEGER, date_last_viewed INTEGER, mailbox INTEGER, flags INTEGER,
            size INTEGER, snippet INTEGER, deleted INTEGER);
         CREATE TABLE recipients (ROWID INTEGER PRIMARY KEY, message_id INTEGER, type INTEGER, address_id INTEGER, position INTEGER);
         CREATE TABLE attachments (ROWID INTEGER PRIMARY KEY, message_id INTEGER, name TEXT);
         INSERT INTO addresses VALUES (1, 'bob@x.org', 'Bob'), (2, 'ann@x.org', 'ann@x.org');
         INSERT INTO subjects VALUES (1, 'Plan', 'plan');
         INSERT INTO mailboxes VALUES (1, 'local://U/Drafts');
         INSERT INTO messages VALUES (4, 1, 'Fwd: ', 1, 1500000000, 1500000000, 1500000000, 1, 8623686851, 3000, NULL, 1);
         INSERT INTO recipients VALUES (1, 4, 0, 2, 1), (2, 4, 0, 1, 0);
         INSERT INTO attachments VALUES (1, 4, 'plan.pdf');",
    );
    let r = index::artifacts(&db);
    assert_eq!(r.len(), 1);
    let d = &r[0].data;
    assert_eq!(d["subject"], "Fwd: Plan");
    assert_eq!(d["from"], "Bob <bob@x.org>");
    // The recipients in the client's order; a name equal to the address is not repeated.
    assert_eq!(d["to"], "Bob <bob@x.org>, ann@x.org");
    assert_eq!(d["flag_names"], "read, deleted, draft");
    assert_eq!(d["attachments"], serde_json::json!(["plan.pdf"]));
    assert_eq!(d["account"], "U");
    assert_eq!(d["folder"], "Drafts");
    assert_eq!(d["last_viewed"], "2017-07-14 02:40:00");
    assert_eq!(r[0].origin_locator.as_deref(), Some("message 4"));
    assert_eq!(r[0].title.as_deref(), Some("Fwd: Plan"));
    // A database with none of the tables gives nothing, a damaged one never panics.
    assert!(index::artifacts(&database("CREATE TABLE t (a);")).is_empty());
}

#[test]
fn recipients_are_found_under_either_name_of_their_columns() {
    let db = database(
        "CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT);
         CREATE TABLE messages (ROWID INTEGER PRIMARY KEY, sender INTEGER, subject INTEGER);
         CREATE TABLE recipients (ROWID INTEGER PRIMARY KEY, message INTEGER, type INTEGER, address INTEGER, position INTEGER);
         INSERT INTO addresses VALUES (1, 'ann@x.org', 'Ann'), (2, 'bob@x.org', NULL);
         INSERT INTO messages VALUES (1, 1, NULL);
         INSERT INTO recipients VALUES (1, 1, 0, 2, 0), (2, 1, 1, 1, 0);",
    );
    let r = index::artifacts(&db);
    assert_eq!(r[0].data["to"], "bob@x.org");
    assert_eq!(r[0].data["cc"], "Ann <ann@x.org>");
}

#[test]
fn a_damaged_index_never_panics() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Envelope Index");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT);
         CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, subject TEXT, normalized_subject TEXT);
         CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, url TEXT);
         CREATE TABLE messages (ROWID INTEGER PRIMARY KEY, sender INTEGER, subject_prefix TEXT, subject INTEGER,
            date_sent INTEGER, date_received INTEGER, date_last_viewed INTEGER, mailbox INTEGER, flags INTEGER, size INTEGER, snippet TEXT);
         INSERT INTO addresses VALUES (1, 'a@x', 'A');
         INSERT INTO mailboxes VALUES (1, 'imap://U/INBOX');
         INSERT INTO messages VALUES (1, 1, '', 1, 9223372036854775807, -5, 9223372036854775807, 1, -1, -3, 'x');",
    )
    .unwrap();
    drop(conn);
    let good = std::fs::read(path).unwrap();
    // Absurd values in the rows are no dates and no flags, not a panic.
    let db = Database::open(
        Arc::new(crate::datasource::memory::BytesSource::new(good.clone())),
        None,
    )
    .unwrap();
    assert_eq!(index::artifacts(&db).len(), 1);
    let mut seed = 7u32;
    for _ in 0..200 {
        let mut b = good.clone();
        for _ in 0..12 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed as usize >> 4) % b.len();
            b[at] ^= (seed >> 3) as u8 | 1;
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        b.truncate(b.len() - (seed as usize >> 8) % (b.len() / 2));
        if let Ok(db) = Database::open(
            Arc::new(crate::datasource::memory::BytesSource::new(b)),
            None,
        ) {
            let _ = index::artifacts(&db);
        }
    }
}

/// `FORENSICS_APPLE_MAIL_DIR=<a folder holding `V<n>/MailData/Envelope Index` and the
/// `.emlx` files>`: every message of the index against its `.emlx` -- subject,
/// sender, recipients, date --, to check the index's reading on a real profile.
#[test]
#[ignore]
fn real_the_index_says_what_the_emlx_files_say() {
    let Ok(root) = std::env::var("FORENSICS_APPLE_MAIL_DIR") else {
        return;
    };
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(std::path::Path::new(&root), &mut files);
    let index_path = files
        .iter()
        .find(|p| p.file_name().is_some_and(|n| n == "Envelope Index"))
        .expect("an Envelope Index");
    let wal = std::fs::read(format!("{}-wal", index_path.display())).ok();
    let db = Database::open(
        Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(index_path).unwrap(),
        )),
        wal.map(|w| {
            Arc::new(crate::datasource::memory::BytesSource::new(w))
                as Arc<dyn crate::datasource::DataSource>
        }),
    )
    .unwrap();
    let rows = index::artifacts(&db);
    let mut emlx: HashMap<i64, std::path::PathBuf> = HashMap::new();
    for f in &files {
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        if let Some(n) = name.split('.').next().filter(|_| name.ends_with(".emlx")) {
            if let Ok(id) = n.parse() {
                emlx.insert(id, f.clone());
            }
        }
    }
    let addr = |s: &str| -> Vec<String> {
        let mut v: Vec<String> = s
            .split(',')
            .filter_map(|p| {
                let p = p.trim();
                let a = p
                    .rsplit_once('<')
                    .map_or(p, |(_, a)| a.trim_end_matches('>'));
                (!a.is_empty()).then(|| a.to_ascii_lowercase())
            })
            .collect();
        v.sort();
        v
    };
    let (mut checked, mut missing, mut bad) = (0, 0, 0);
    for r in &rows {
        let id = r.data["rowid"].as_i64().unwrap();
        let Some(path) = emlx.get(&id) else {
            missing += 1;
            continue;
        };
        let bytes = std::fs::read(path).unwrap();
        let e = parse_emlx(&bytes).unwrap();
        let s = crate::mail::message::summarize(&bytes[e.offset..e.offset + e.length]);
        let text = |k: &str| {
            r.data
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let mut why = Vec::new();
        if text("subject").trim() != s.subject.trim() {
            why.push("subject");
        }
        if addr(&text("from")) != addr(&s.from_addr) {
            why.push("from");
        }
        if addr(&text("to")) != addr(&s.to) {
            why.push("to");
        }
        if addr(&text("cc")) != addr(&s.cc) {
            why.push("cc");
        }
        if s.date.is_some() && Some(text("date")) != s.date && Some(text("received")) != s.date {
            why.push("date");
        }
        if !why.is_empty() {
            bad += 1;
            println!("message {id}: differs in {why:?}");
        }
        checked += 1;
    }
    println!(
        "{} index rows, {checked} compared with their .emlx, {missing} without one, {bad} differing",
        rows.len()
    );
    // The same real index, damaged at random, never panics.
    let good = std::fs::read(index_path).unwrap();
    let mut seed = 11u32;
    for _ in 0..300 {
        let mut b = good.clone();
        for _ in 0..20 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed as usize >> 4) % b.len();
            b[at] ^= (seed >> 3) as u8 | 1;
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        b.truncate(b.len() - (seed as usize >> 8) % (b.len() / 2));
        if let Ok(db) = Database::open(
            Arc::new(crate::datasource::memory::BytesSource::new(b)),
            None,
        ) {
            let _ = index::artifacts(&db);
        }
    }
    // A draft the user kept typing is saved in its `.emlx` before the index
    // catches up (message 23 of the Mojave's: a recipient still being typed).
    assert!(bad * 10 <= checked, "{bad} of {checked} differ");
}

#[test]
fn the_index_is_handed_on_in_parts_that_make_the_whole() {
    let db = database(
        "CREATE TABLE messages (ROWID INTEGER PRIMARY KEY, sender INTEGER, subject INTEGER);
         INSERT INTO messages VALUES (1, NULL, NULL), (2, NULL, NULL), (3, NULL, NULL), (4, NULL, NULL), (5, NULL, NULL);",
    );
    let parts = |rows: usize| {
        let mut sizes = Vec::new();
        index::artifacts_in_parts(&db, rows, &mut |p| sizes.push(p.len()));
        sizes
    };
    assert_eq!(parts(2), [2, 2, 1]);
    // A multiple of the part size leaves no empty last part.
    assert_eq!(parts(5), [5]);
    assert_eq!(index::artifacts(&db).len(), 5);
    // No message at all: one empty call, so that the caller always has a last part.
    let none = database("CREATE TABLE t (a);");
    let mut calls = Vec::new();
    index::artifacts_in_parts(&none, 2, &mut |p| calls.push(p.len()));
    assert_eq!(calls, [0]);
}

#[test]
fn an_iphones_mail_is_placed_without_a_version_folder() {
    let mail = "/private/var/mobile/Library/Mail";
    let eml = format!("{mail}/{ACCOUNT}/INBOX.mbox/G/Data/0/Messages/17.partial.emlx");
    let l = at(&eml).unwrap();
    assert_eq!(
        (l.role, l.server_dir.as_str(), l.folder.as_str()),
        (Role::MaildirMessage, ACCOUNT, "INBOX")
    );
    assert_eq!(l.profile_root, mail);
    // The index sits at the top of the profile, the accounts beside it.
    assert_eq!(
        at(&format!("{mail}/Envelope Index")).unwrap().role,
        Role::MessageStore
    );
    assert_eq!(
        at(&format!("{mail}/Envelope Index-wal")).unwrap().role,
        Role::MessageStore
    );
    let accounts = "/private/var/mobile/Library/Accounts/Accounts3.sqlite";
    assert_eq!(at(accounts).unwrap().role, Role::Settings);
    // A Mac's Accounts3 is not read: only an iPhone's.
    assert!(at("/Users/a/Library/Accounts/Accounts3.sqlite").is_none());
}
