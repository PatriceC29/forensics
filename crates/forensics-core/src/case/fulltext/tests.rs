use super::*;
use crate::case::Case;

/// A case with two sources, ids 1 and 2.
fn case() -> (tempfile::TempDir, Case) {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "FTS", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = crate::case::hosts::create_host(conn, "PC").unwrap();
    for name in ["a.E01", "b.E01"] {
        crate::case::sources::add_source(
            conn,
            &crate::case::sources::NewSource {
                host_id: host,
                display_name: name,
                backend_kind: "e01_image",
                origin_path: Some("/tmp/x"),
                ..Default::default()
            },
        )
        .unwrap();
    }
    (dir, case)
}

fn doc(kind: Kind, file_id: i64, reference: &str, title: &str, body: &str) -> NewDoc {
    NewDoc {
        source_id: 1,
        kind,
        file_id,
        reference: reference.into(),
        title: title.into(),
        people: String::new(),
        body: body.into(),
        files: String::new(),
        stored_text: None,
        seam: 0,
    }
}

fn search_ids(conn: &Connection, text: &str) -> Vec<i64> {
    let q = Query {
        text: text.into(),
        limit: 50,
        ..Default::default()
    };
    search(conn, &q)
        .unwrap()
        .0
        .iter()
        .map(|h| h.doc_id)
        .collect()
}

#[test]
fn words_phrases_prefixes_and_exclusions() {
    let (_d, case) = case();
    let conn = case.connection();
    add(
        conn,
        &[
            doc(
                Kind::File,
                10,
                "",
                "rapport.txt",
                "La réunion de bonne année a lieu demain",
            ),
            doc(
                Kind::Mail,
                11,
                "0",
                "Facture n° 42",
                "Merci de régler la facture avant la réunion",
            ),
            doc(Kind::Artifact, 12, "x", "powershell.exe", "ran at night"),
        ],
    )
    .unwrap();
    // Case and accents are folded.
    assert_eq!(search_ids(conn, "REUNION").len(), 2);
    assert_eq!(
        search_ids(conn, "bonne annee"),
        search_ids(conn, "année bonne")
    );
    // A phrase keeps the order.
    assert_eq!(search_ids(conn, "\"bonne année\"").len(), 1);
    assert!(search_ids(conn, "\"année bonne\"").is_empty());
    // A prefix, an OR, an exclusion, a column.
    assert_eq!(search_ids(conn, "fact*").len(), 1);
    assert_eq!(search_ids(conn, "powershell OR facture").len(), 2);
    assert_eq!(search_ids(conn, "réunion -facture").len(), 1);
    assert_eq!(search_ids(conn, "title:rapport").len(), 1);
    assert!(search_ids(conn, "body:rapport").is_empty());
    // Operators typed by chance are not a syntax error.
    for q in [
        "AND", "( ", "\"", "-", "a:b", "NEAR(", "*", "foo\"bar", "title:",
    ] {
        let _ = search(
            conn,
            &Query {
                text: q.into(),
                limit: 5,
                ..Default::default()
            },
        )
        .unwrap();
    }
}

#[test]
fn kinds_and_sources_narrow_a_search() {
    let (_d, case) = case();
    let conn = case.connection();
    let mut other = doc(Kind::File, 20, "", "b.txt", "shared word");
    other.source_id = 2;
    add(
        conn,
        &[
            doc(Kind::File, 10, "", "a.txt", "shared word"),
            doc(Kind::Mail, 11, "5", "m", "shared word"),
            other,
        ],
    )
    .unwrap();
    let find = |kinds: Vec<Kind>, source_id| {
        search(
            conn,
            &Query {
                text: "shared".into(),
                kinds,
                source_id,
                limit: 10,
                offset: 0,
            },
        )
        .unwrap()
    };
    assert_eq!(find(vec![], None).1, 3);
    assert_eq!(find(vec![Kind::Mail], None).0[0].reference, "5");
    assert_eq!(find(vec![], Some(2)).1, 1);
    assert_eq!(find(vec![Kind::File], Some(1)).0.len(), 1);
}

#[test]
fn a_file_is_indexed_again_in_place_and_a_source_purged() {
    let (_d, case) = case();
    let conn = case.connection();
    // The files 1 to 13 of the first source.
    let files: Vec<crate::case::file_refs::NewFile> = (1..=13)
        .map(|n| crate::case::file_refs::NewFile {
            address: format!("n:{n}"),
            path: format!("/{n}"),
            ..Default::default()
        })
        .collect();
    crate::case::file_refs::upsert_files(conn, 1, None, &files).unwrap();
    add(
        conn,
        &[
            doc(Kind::File, 10, "", "a", "alpha"),
            doc(Kind::Mail, 11, "0", "m", "alpha"),
            doc(Kind::Mail, 11, "9", "n", "beta"),
        ],
    )
    .unwrap();
    assert_eq!(search_ids(conn, "alpha").len(), 2);
    // The mailbox is indexed again: its messages are replaced.
    remove_file_docs(conn, 1, Kind::Mail, 11).unwrap();
    add(conn, &[doc(Kind::Mail, 11, "0", "m", "gamma")]).unwrap();
    assert_eq!(search_ids(conn, "alpha").len(), 1);
    assert!(search_ids(conn, "beta").is_empty());
    assert_eq!(search_ids(conn, "gamma").len(), 1);
    assert_eq!(
        indexed_files(&in_hand(conn), 1, Kind::Mail).unwrap(),
        HashSet::from([11])
    );
    assert_eq!(
        counts(conn, None).unwrap(),
        Counts {
            files: 1,
            mail: 1,
            artifacts: 0,
            messengers: 0
        }
    );
    // A file read with no text is one the index holds, without a document;
    // given text later, it loses the mark.
    mark_no_text(conn, 1, 12, false).unwrap();
    mark_no_text(conn, 1, 10, true).unwrap();
    // A run with OCR reads again what one without marked.
    assert_eq!(
        no_text_without_ocr(&in_hand(conn), 1).unwrap(),
        HashSet::from([12])
    );
    assert_eq!(
        indexed_files(&in_hand(conn), 1, Kind::File).unwrap(),
        HashSet::from([10, 12])
    );
    assert!(
        search_ids(conn, "alpha").is_empty(),
        "its old document goes"
    );
    assert_eq!(counts(conn, Some(1)).unwrap().files, 0);
    remove_file_docs(conn, 1, Kind::File, 12).unwrap();
    assert_eq!(
        indexed_files(&in_hand(conn), 1, Kind::File).unwrap(),
        HashSet::from([10])
    );
    remove_kind(conn, 1, Kind::File).unwrap();
    assert!(indexed_files(&in_hand(conn), 1, Kind::File)
        .unwrap()
        .is_empty());
    mark_no_text(conn, 1, 13, false).unwrap();
    purge_sources(conn, &[1]).unwrap();
    assert_eq!(counts(conn, None).unwrap(), Counts::default());
    assert!(indexed_files(&in_hand(conn), 1, Kind::File)
        .unwrap()
        .is_empty());
    assert!(search_ids(conn, "gamma").is_empty());
}

#[test]
fn a_case_from_before_the_index_gets_its_tables() {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "OLD", &std::collections::BTreeMap::new(), None).unwrap();
    let path = case.path().to_path_buf();
    case.connection()
        .execute_batch("DROP TABLE IF EXISTS fulltext; DROP TABLE fulltext_doc;")
        .unwrap();
    case.connection()
        .pragma_update(None, "user_version", 30)
        .unwrap();
    case.close(true).unwrap();
    let case = Case::open(&path).unwrap();
    let host = crate::case::hosts::create_host(case.connection(), "PC").unwrap();
    crate::case::sources::add_source(
        case.connection(),
        &crate::case::sources::NewSource {
            host_id: host,
            display_name: "a.E01",
            backend_kind: "e01_image",
            origin_path: Some("/tmp/x"),
            ..Default::default()
        },
    )
    .unwrap();
    add(case.connection(), &[doc(Kind::File, 1, "", "t", "hello")]).unwrap();
    assert_eq!(search_ids(case.connection(), "hello").len(), 1);
}

#[test]
fn a_hit_resolves_to_its_row_by_identity() {
    use crate::case::mail::tests as mail_tests;
    let (_d, case, source, file) = mail_tests::case_with_file();
    let conn = case.connection();
    let inbox = {
        let profile = crate::case::mail::ensure_profile(conn, source, "thunderbird", "/p").unwrap();
        let account = crate::case::mail::ensure_account(conn, profile, "pop.x.org").unwrap();
        crate::case::mail::ensure_folder(conn, account, "INBOX", Some(file)).unwrap()
    };
    crate::case::mail::insert_messages(
        conn,
        source,
        inbox,
        file,
        &[mail_tests::msg(
            2,
            "Invoice",
            "<a@x>",
            "",
            "2024-01-01 10:00:00",
        )],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO windows_artifact (source_id, kind, occurred, title, data, origin_file_id, origin_locator, created_on)
         VALUES (?1, 'prefetch', '2024-01-02 03:04:05', 'CALC.EXE', '{}', ?2, 'rec 1', 'now')",
        params![source, file],
    )
    .unwrap();
    let hit = |kind, file_id, reference: &str| Hit {
        doc_id: 1,
        kind,
        source_id: source,
        file_id,
        reference: reference.into(),
        title: String::new(),
    };
    let found = resolve(
        conn,
        vec![
            hit(Kind::File, file, ""),
            hit(Kind::Mail, file, "2000"),
            hit(Kind::Mail, file, "999"), // replaced: dropped
            hit(
                Kind::Artifact,
                file,
                "prefetch\u{1f}rec 1\u{1f}2024-01-02 03:04:05\u{1f}CALC.EXE",
            ),
        ],
    )
    .unwrap();
    assert_eq!(found.len(), 3);
    assert!(found[0].address.is_some() && found[0].detail.ends_with("/INBOX"));
    assert_eq!(
        (found[1].name.as_str(), found[1].folder_id),
        ("Invoice", Some(inbox))
    );
    assert_eq!(found[2].artifact_kind.as_deref(), Some("prefetch"));
    assert_eq!(found[2].name, "CALC.EXE");
}

#[test]
fn a_case_of_the_first_index_gets_the_stored_text_column() {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "V31", &std::collections::BTreeMap::new(), None).unwrap();
    let path = case.path().to_path_buf();
    case.connection()
        .execute_batch("ALTER TABLE fulltext_doc DROP COLUMN text")
        .unwrap();
    case.connection()
        .pragma_update(None, "user_version", 31)
        .unwrap();
    case.close(true).unwrap();
    let case = Case::open(&path).unwrap();
    let conn = case.connection();
    let host = crate::case::hosts::create_host(conn, "PC").unwrap();
    crate::case::sources::add_source(
        conn,
        &crate::case::sources::NewSource {
            host_id: host,
            display_name: "a.E01",
            backend_kind: "e01_image",
            origin_path: Some("/tmp/x"),
            ..Default::default()
        },
    )
    .unwrap();
    let mut d = doc(Kind::File, 1, "ocr:0", "scan.pdf", "texte lu");
    d.stored_text = Some("texte lu par l'OCR".into());
    add(conn, &[d]).unwrap();
    let hit = &search(
        conn,
        &Query {
            text: "lu".into(),
            limit: 5,
            ..Default::default()
        },
    )
    .unwrap()
    .0[0];
    assert_eq!(
        stored_text(conn, hit.doc_id).unwrap().as_deref(),
        Some("texte lu par l'OCR")
    );
}

/// What the advanced search asks the index for a term finds a document whose
/// words run from its title into its body: the reading (title, people, body,
/// files end to end) finds the phrase there, so the index must not leave the
/// document out.
#[test]
fn the_index_finds_words_that_run_from_one_column_to_the_next() {
    let (_d, case) = case();
    let conn = case.connection();
    add(
        conn,
        &[doc(
            Kind::File,
            7,
            "",
            "Le rapport",
            "confidentiel du 3 mai",
        )],
    )
    .unwrap();
    let terms = crate::search::text::parse_terms("rapport confidentiel").unwrap();
    let q = crate::search::text::fts_query(&terms[0]).unwrap();
    let found = matching(&in_hand(conn), 1, &q).unwrap().docs;
    assert_eq!(found.iter().map(|(_, f, _)| *f).collect::<Vec<_>>(), [7]);
}

#[test]
fn the_query_reading() {
    let t = |text: &str, prefix: bool| Expr::Term {
        column: None,
        text: text.into(),
        prefix,
    };
    let b = Box::new;
    assert_eq!(
        parse("hello world").unwrap(),
        Expr::And(b(t("hello", false)), b(t("world", false)))
    );
    assert_eq!(parse("fact*").unwrap(), t("fact", true));
    assert_eq!(
        parse("a OR b").unwrap(),
        Expr::Or(b(t("a", false)), b(t("b", false)))
    );
    assert_eq!(
        parse("a -b").unwrap(),
        Expr::AndNot(b(t("a", false)), b(t("b", false)))
    );
    assert_eq!(
        parse("title:x").unwrap(),
        Expr::Term {
            column: Some(Column::Title),
            text: "x".into(),
            prefix: false
        }
    );
    assert_eq!(parse("\"two words\"").unwrap(), t("two words", false));
    assert_eq!(parse("  ?! "), None);
    assert_eq!(parse(""), None);
}

use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;
use crate::mail::{mbox, message};

fn mailboxes(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    for e in read.flatten() {
        let p = e.path();
        if p.is_dir() {
            mailboxes(&p, out);
        } else if p.extension().is_none() && p.metadata().is_ok_and(|m| m.len() > 0) {
            if let Ok(src) = FileDataSource::open(&p) {
                if mbox::looks_like_mbox(&src) {
                    out.push(p);
                }
            }
        }
    }
}

/// `FORENSICS_MAIL_DIR`: a real profile. Builds the same index in several
/// FTS5 configurations and prints sizes and times.
#[test]
#[ignore]
fn probe_fts5_on_a_real_profile() {
    let Ok(dir) = std::env::var("FORENSICS_MAIL_DIR") else {
        return;
    };
    let out_dir = std::env::var("FORENSICS_PROBE_OUT").unwrap_or_else(|_| "/tmp".into());
    let configs: Vec<(&str, &str)> = vec![
        ("full", "tokenize='unicode61 remove_diacritics 2'"),
        (
            "column",
            "tokenize='unicode61 remove_diacritics 2', detail=column",
        ),
        (
            "none",
            "tokenize='unicode61 remove_diacritics 2', detail=none",
        ),
    ];
    let mut dbs: Vec<(String, Connection, PathBuf)> = Vec::new();
    for (name, opts) in &configs {
        let path = Path::new(&out_dir).join(format!("fts-{name}.sqlite"));
        let _ = std::fs::remove_file(&path);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN;")
            .unwrap();
        let opts = format!("{opts}, content='', contentless_delete=1");
        conn.execute_batch(&format!(
            "CREATE VIRTUAL TABLE t USING fts5(subject, people, body, files, {opts});"
        ))
        .unwrap();
        dbs.push((name.to_string(), conn, path));
    }

    let mut boxes = Vec::new();
    mailboxes(Path::new(&dir), &mut boxes);
    let (mut messages, mut extract_ns, mut text_bytes) = (0u64, 0u128, 0u64);
    let mut insert_ns = vec![0u128; dbs.len()];
    let t0 = Instant::now();
    for path in &boxes {
        let src = FileDataSource::open(path).unwrap();
        let mut entries = Vec::new();
        mbox::scan(&src, &mut |e| {
            entries.push(e);
            true
        });
        for e in entries {
            if e.len() > 64 << 20 {
                continue;
            }
            let Ok(raw) = src.read_range(e.body..e.end) else {
                continue;
            };
            let t = Instant::now();
            let st = message::search_text(&raw);
            extract_ns += t.elapsed().as_nanos();
            text_bytes +=
                (st.subject.len() + st.people.len() + st.body.len() + st.files.len()) as u64;
            messages += 1;
            for (i, (_, conn, _)) in dbs.iter().enumerate() {
                let t = Instant::now();
                conn.execute(
                    "INSERT INTO t(rowid, subject, people, body, files) VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![messages as i64, st.subject, st.people, st.body, st.files],
                )
                .unwrap();
                insert_ns[i] += t.elapsed().as_nanos();
            }
        }
    }
    println!(
        "{} mailboxes, {messages} messages, {:.1} MB of text, extraction {:.1} s, total {:.1} s",
        boxes.len(),
        text_bytes as f64 / 1e6,
        extract_ns as f64 / 1e9,
        t0.elapsed().as_secs_f64()
    );
    for (i, (name, conn, path)) in dbs.iter().enumerate() {
        let t = Instant::now();
        conn.execute_batch("COMMIT;").unwrap();
        println!(
            "{name}: insert {:.1} s, commit {:.1} s, file {:.1} MB",
            insert_ns[i] as f64 / 1e9,
            t.elapsed().as_secs_f64(),
            std::fs::metadata(path).unwrap().len() as f64 / 1e6
        );
        for q in [
            "facture",
            "réunion",
            "factu*",
            "\"bonne année\"",
            "subject:rapport",
            "zzzzqqqq",
        ] {
            let t = Instant::now();
            let n: i64 = conn
                .query_row("SELECT count(*) FROM t WHERE t MATCH ?1", [q], |r| r.get(0))
                .unwrap_or(-1);
            println!(
                "   {q:20} {n:7} hits {:.1} ms",
                t.elapsed().as_secs_f64() * 1000.0
            );
        }
    }
}

#[test]
fn instant_messages_are_indexed_from_the_case_rows_and_found_by_identity() {
    use crate::case::messenger::{add_account, add_chats, add_messages, finish_source};
    use crate::messenger::{Account, Attachment, Chat, ChatKind, Message, MessageKind};
    let (_d, case) = case();
    let conn = case.connection();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir)
         VALUES (1, 'a:1', 'ChatStorage.sqlite', '/G/ChatStorage.sqlite', 0)",
        [],
    )
    .unwrap();
    let store: i64 = conn
        .query_row("SELECT id FROM file_ref", [], |r| r.get(0))
        .unwrap();
    let account = Account {
        app: "whatsapp",
        name: Some("Moi".into()),
        ..Default::default()
    };
    let id = add_account(conn, 1, &account, store, "/G/Message").unwrap();
    let chat = Chat {
        key: "g1".into(),
        kind: ChatKind::Group,
        name: Some("Les amis".into()),
        archived: false,
        hidden: false,
        removed: false,
        unread: 0,
        last_message: None,
        created: None,
        creator: None,
        members: Vec::new(),
    };
    let chats = add_chats(conn, id, &[chat]).unwrap();
    let message = |row: i64, from_me: bool, text: Option<&str>, path: Option<&str>| Message {
        chat: "g1".into(),
        row,
        from_me,
        sender: (!from_me).then(|| "ada@s.whatsapp.net".into()),
        sender_name: (!from_me).then(|| "Ada".into()),
        sent: Some("2026-05-09 06:13:20".into()),
        kind: MessageKind::Text,
        text: text.map(String::from),
        status: None,
        starred: false,
        event: None,
        id: None,
        quote: None,
        reactions: None,
        edits: None,
        receipts: None,
        forwarded: None,
        attachment: path.map(|p| Attachment {
            path: Some(p.into()),
            title: Some("facture".into()),
            ..Default::default()
        }),
    };
    let mut answer = message(2, true, Some("d'accord"), None);
    answer.quote = Some("Ada: ouvre le portail".into());
    answer.reactions = Some("👍 Bob".into());
    answer.edits = Some("2026-05-09 06:10:00 UTC: d'acord".into());
    add_messages(
        conn,
        &chats,
        &[
            message(1, false, Some("rendez-vous au phare"), None),
            answer,
            message(3, false, None, Some("Media/2026/scan.pdf")),
            message(4, false, None, None), // nothing to index
        ],
    )
    .unwrap();
    finish_source(&crate::case::parts::in_hand(conn), 1).unwrap();

    let (docs, last) = messenger_docs(conn, 1, 0, 100).unwrap();
    assert_eq!(docs.len(), 3);
    assert_eq!(heads(conn, 1).unwrap()[3], Some(last + 1)); // the bare one is the newest
    let first = &docs[0];
    assert_eq!(
        (
            first.title.as_str(),
            first.reference.as_str(),
            first.file_id
        ),
        ("Les amis", "1", store)
    );
    assert!(first.people.contains("Ada") && first.people.contains("ada@s.whatsapp.net"));
    assert_eq!(docs[1].people, "Moi", "my own words are mine");
    assert_eq!(
        docs[1].body,
        "d'accord\nAda: ouvre le portail\n👍 Bob\n2026-05-09 06:10:00 UTC: d'acord"
    );
    assert_eq!(docs[2].files, "facture scan.pdf");
    add(conn, &docs).unwrap();
    assert_eq!(counts(conn, Some(1)).unwrap().messengers, 3);

    // By a word of the text, by the sender, by an attachment's file name.
    // (and by what a reply quotes, or who reacted to it).
    for word in ["phare", "Ada", "scan", "portail", "Bob", "acord"] {
        let hits = search(
            conn,
            &Query {
                text: word.into(),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap()
        .0;
        assert!(!hits.is_empty(), "{word}");
        assert!(hits.iter().all(|h| h.kind == Kind::Messenger));
    }
    let hits = search(
        conn,
        &Query {
            text: "phare".into(),
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap()
    .0;
    let found = resolve(conn, hits.clone()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "rendez-vous au phare");
    assert_eq!(found[0].detail, "whatsapp › Les amis — Ada");
    assert_eq!(found[0].folder_id, Some(chats["g1"]));
    assert_eq!(
        messenger_doc(conn, found[0].id).unwrap().unwrap().reference,
        "1"
    );

    // Indexing again replaces them; a message that is gone resolves to nothing.
    remove_kind(conn, 1, Kind::Messenger).unwrap();
    assert_eq!(counts(conn, None).unwrap().messengers, 0);
    conn.execute("UPDATE messenger_message SET deleted_on = 'x'", [])
        .unwrap();
    assert!(resolve(conn, hits).unwrap().is_empty());
    assert!(messenger_docs(conn, 1, 0, 100).unwrap().0.is_empty());
}

/// A file row of `source` (`file_ref`), its id.
fn file(conn: &Connection, source: i64, address: &str, path: &str, size: i64) -> i64 {
    let name = path.rsplit('/').next().unwrap();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, size_bytes) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![source, address, name, path, size],
    )
    .unwrap();
    conn.last_insert_rowid()
}

/// `file`'s documents as indexed by reading it: its name, its path.
fn file_docs(conn: &Connection, source: i64, file: i64, pieces: &[&str]) {
    let (name, path): (String, String) = conn
        .query_row(
            "SELECT name, path FROM file_ref WHERE id = ?1",
            [file],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let docs: Vec<NewDoc> = pieces
        .iter()
        .enumerate()
        .map(|(i, body)| NewDoc {
            source_id: source,
            reference: if i == 0 {
                String::new()
            } else {
                (i * 1000).to_string()
            },
            files: path.clone(),
            ..doc(Kind::File, file, "", &name, body)
        })
        .collect();
    add(conn, &docs).unwrap();
}

/// What a search of `source` finds, `(file, ref)`.
fn found(conn: &Connection, source: i64, text: &str) -> Vec<(i64, String)> {
    let mut out: Vec<(i64, String)> = matching(&in_hand(conn), source, text)
        .unwrap()
        .docs
        .into_iter()
        .map(|(_, f, r)| (f, r))
        .collect();
    out.sort();
    out
}

/// Documents whose words match `text`, once the case committed them as a
/// save does (the words of removed documents go then).
fn words_matching(conn: &Connection, text: &str) -> i64 {
    let w = words(conn).unwrap();
    commit_with_case(conn, &w).unwrap();
    w.all(&parse(text).unwrap()).unwrap().len() as i64
}

fn fts_rows(conn: &Connection) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM fulltext_doc WHERE words_of IS NULL",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn a_copy_of_an_indexed_file_shares_its_words_and_is_found_as_itself() {
    let (_d, case) = case();
    let conn = case.connection();
    let live = file(conn, 1, "ntfs:5-1", "/Users/x/note.txt", 40);
    let copy = file(conn, 2, "ntfs:5-1", "/Users/x/note.txt", 40);
    file_docs(conn, 1, live, &["la réunion secrète", "suite du texte"]);
    assert_eq!(add_same(conn, 2, copy, live).unwrap(), 2);
    // No new words: the copy's documents share the live file's.
    assert_eq!(fts_rows(conn), 2);
    assert_eq!(found(conn, 2, "réunion"), vec![(copy, String::new())]);
    assert_eq!(found(conn, 2, "suite"), vec![(copy, "1000".to_string())]);
    assert_eq!(found(conn, 1, "réunion"), vec![(live, String::new())]);
    // Both are results of a search over the case, each as itself.
    let hits = search(
        conn,
        &Query {
            text: "réunion".into(),
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(hits.1, 2);
    let mut files: Vec<i64> = hits.0.iter().map(|h| h.file_id).collect();
    files.sort();
    assert_eq!(files, vec![live, copy]);
    // Indexed: a new run skips it.
    assert!(indexed_files(&in_hand(conn), 2, Kind::File)
        .unwrap()
        .contains(&copy));
}

#[test]
fn a_copy_of_another_name_path_or_size_is_not_indexed_as_the_file() {
    let (_d, case) = case();
    let conn = case.connection();
    let live = file(conn, 1, "ntfs:5-1", "/Users/x/note.txt", 40);
    file_docs(conn, 1, live, &["la réunion"]);
    let renamed = file(conn, 2, "ntfs:6-1", "/Users/x/autre.txt", 40);
    let moved = file(conn, 2, "ntfs:7-1", "/Users/y/note.txt", 40);
    let longer = file(conn, 2, "ntfs:8-1", "/Users/x/note.txt", 41);
    for other in [renamed, moved, longer] {
        assert_eq!(add_same(conn, 2, other, live).unwrap(), 0);
    }
    // Nor a file as itself, nor as a file with no documents.
    assert_eq!(add_same(conn, 1, live, live).unwrap(), 0);
    let empty = file(conn, 1, "ntfs:9-1", "/Users/x/vide.txt", 40);
    let empty_copy = file(conn, 2, "ntfs:9-1", "/Users/x/vide.txt", 40);
    assert_eq!(add_same(conn, 2, empty_copy, empty).unwrap(), 0);
    assert_eq!(found(conn, 2, "réunion"), vec![]);
}

#[test]
fn the_words_stay_when_the_file_that_holds_them_goes() {
    let (_d, case) = case();
    let conn = case.connection();
    let live = file(conn, 1, "ntfs:5-1", "/Users/x/note.txt", 40);
    let copy = file(conn, 2, "ntfs:5-1", "/Users/x/note.txt", 40);
    file_docs(conn, 1, live, &["la réunion secrète", "suite du texte"]);
    add_same(conn, 2, copy, live).unwrap();
    // The live file indexed again: the copy keeps the words it shared.
    remove_file_docs(conn, 1, Kind::File, live).unwrap();
    assert_eq!(found(conn, 1, "réunion"), vec![]);
    assert_eq!(found(conn, 2, "réunion"), vec![(copy, String::new())]);
    assert_eq!(found(conn, 2, "suite"), vec![(copy, "1000".to_string())]);
    assert_eq!(fts_rows(conn), 2);
    // Indexed again, it has its own words; the copy goes, and its words.
    file_docs(conn, 1, live, &["la réunion secrète", "suite du texte"]);
    remove_file_docs(conn, 2, Kind::File, copy).unwrap();
    assert_eq!(found(conn, 2, "réunion"), vec![]);
    assert_eq!(found(conn, 1, "réunion"), vec![(live, String::new())]);
    assert_eq!(fts_rows(conn), 2);
    let words = words_matching(conn, "reunion");
    assert_eq!(words, 1);
}

#[test]
fn a_source_purged_hands_its_shared_words_to_the_copies_that_stay() {
    let (_d, case) = case();
    let conn = case.connection();
    let live = file(conn, 1, "ntfs:5-1", "/Users/x/note.txt", 40);
    let copy = file(conn, 2, "ntfs:5-1", "/Users/x/note.txt", 40);
    let other = file(conn, 1, "ntfs:6-1", "/Users/x/autre.txt", 10);
    file_docs(conn, 1, live, &["la réunion secrète"]);
    file_docs(conn, 1, other, &["rien de secret"]);
    add_same(conn, 2, copy, live).unwrap();
    purge_sources(conn, &[1]).unwrap();
    assert_eq!(found(conn, 2, "réunion"), vec![(copy, String::new())]);
    assert_eq!(found(conn, 1, "secret"), vec![]);
    let words = words_matching(conn, "secret");
    assert_eq!(words, 0);
    // The copy's purge then takes the words.
    purge_sources(conn, &[2]).unwrap();
    assert_eq!(fts_rows(conn), 0);
    let words = words_matching(conn, "reunion");
    assert_eq!(words, 0);
}

#[test]
fn a_copy_of_a_copy_shares_the_first_files_words() {
    let (_d, case) = case();
    let conn = case.connection();
    let a = file(conn, 1, "ntfs:5-1", "/Users/x/note.txt", 40);
    let b = file(conn, 2, "ntfs:5-1", "/Users/x/note.txt", 40);
    let c = file(conn, 2, "vss:5-1", "/Users/x/note.txt", 40);
    file_docs(conn, 1, a, &["la réunion"]);
    add_same(conn, 2, b, a).unwrap();
    add_same(conn, 2, c, b).unwrap();
    assert_eq!(fts_rows(conn), 1);
    assert_eq!(
        found(conn, 2, "réunion"),
        vec![(b, String::new()), (c, String::new())]
    );
}

#[test]
fn the_indexed_files_with_a_strong_digest_are_listed() {
    let (_d, case) = case();
    let conn = case.connection();
    let live = file(conn, 1, "ntfs:5-1", "/Users/x/note.txt", 40);
    let unindexed = file(conn, 1, "ntfs:6-1", "/Users/x/b.txt", 3);
    file_docs(conn, 1, live, &["la réunion"]);
    for (f, algorithm) in [
        (live, "SHA-256"),
        (live, "MD5"),
        (live, "SHA-1"),
        (unindexed, "SHA-256"),
    ] {
        crate::case::file_hashes::store_hash(conn, f, algorithm, "ab").unwrap();
    }
    assert_eq!(
        indexed_with_digest(&in_hand(conn)).unwrap(),
        vec![IndexedFile {
            file_id: live,
            size: 40,
            name: "note.txt".into(),
            path: "/Users/x/note.txt".into(),
            algorithm: "SHA-256".into(),
            digest: "ab".into(),
        }]
    );
}

#[test]
fn a_case_of_v61_gets_the_shared_words_column() {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "V61", &std::collections::BTreeMap::new(), None).unwrap();
    let path = case.path().to_path_buf();
    case.connection()
        .execute_batch(
            "DROP TRIGGER fulltext_doc_gone; DROP INDEX idx_fulltext_doc_words;
             ALTER TABLE fulltext_doc DROP COLUMN words_of;",
        )
        .unwrap();
    case.connection()
        .pragma_update(None, "user_version", 61)
        .unwrap();
    case.close(true).unwrap();
    let case = Case::open(&path).unwrap();
    let conn = case.connection();
    let has: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('fulltext_doc') WHERE name = 'words_of'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(has, 1);
    let index: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'idx_fulltext_doc_words'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(index, 1);
}

/// A case of one source with a text file of words `body`, indexed: the
/// case file's path.
fn indexed_case(dir: &Path, body: &str) -> (Case, PathBuf, i64) {
    let case = Case::create(dir, "WORDS", &std::collections::BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = crate::case::hosts::create_host(conn, "PC").unwrap();
    let source = crate::case::sources::add_source(
        conn,
        &crate::case::sources::NewSource {
            host_id: host,
            display_name: "a.E01",
            backend_kind: "e01_image",
            origin_path: Some("/tmp/x"),
            ..Default::default()
        },
    )
    .unwrap();
    let f = file(conn, source, "ntfs:5-1", "/Users/x/note.txt", 40);
    file_docs(conn, source, f, &[body]);
    let path = case.path().to_path_buf();
    (case, path, source)
}

#[test]
fn the_words_are_saved_with_the_case_and_dropped_with_it() {
    let dir = tempfile::tempdir().unwrap();
    // Closed without saving: neither the document nor its words.
    let (case, path, source) = indexed_case(dir.path(), "la réunion secrète");
    assert_eq!(found(case.connection(), source, "réunion").len(), 1);
    case.close(false).unwrap();
    let case = Case::open(&path).unwrap();
    assert_eq!(found(case.connection(), source, "réunion"), vec![]);
    let docs: i64 = case
        .connection()
        .query_row("SELECT COUNT(*) FROM fulltext_doc", [], |r| r.get(0))
        .unwrap();
    assert_eq!(docs, 0);
    case.close(false).unwrap();
    std::fs::remove_dir_all(dir.path().join("WORDS")).unwrap();
    // Saved: both, the words committed as the case's generation.
    let (mut case, path, source) = indexed_case(dir.path(), "la réunion secrète");
    case.save().unwrap();
    case.close(true).unwrap();
    let case = Case::open(&path).unwrap();
    assert_eq!(found(case.connection(), source, "secrète").len(), 1);
    assert_eq!(
        found(case.connection(), source, "\"reunion secrete\"").len(),
        1
    );
    assert_eq!(found(case.connection(), source, "secr*").len(), 1);
    assert_eq!(found(case.connection(), source, "title:note").len(), 1);
    assert_eq!(found(case.connection(), source, "files:users").len(), 1);
    assert_eq!(found(case.connection(), source, "body:note").len(), 0);
}

#[test]
fn documents_whose_words_are_lost_are_dropped_to_be_indexed_again() {
    let dir = tempfile::tempdir().unwrap();
    let (case, path, source) = indexed_case(dir.path(), "la réunion secrète");
    record_run(case.connection(), source, Kind::File, 1).unwrap();
    case.close(true).unwrap();
    // The words' folder gone (deleted, damaged): the case's documents have
    // none, so they go, and so does the record of what was covered.
    std::fs::remove_dir_all(words::folder_of(&path)).unwrap();
    let case = Case::open(&path).unwrap();
    let left: i64 = case
        .connection()
        .query_row(
            "SELECT (SELECT COUNT(*) FROM fulltext_doc) + (SELECT COUNT(*) FROM fulltext_run)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
    assert!(
        indexed_files(&in_hand(case.connection()), source, Kind::File)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_row_id_given_again_finds_only_its_own_words() {
    let dir = tempfile::tempdir().unwrap();
    let (mut case, _path, source) = indexed_case(dir.path(), "ancien texte");
    let conn = case.connection();
    let f: i64 = conn
        .query_row("SELECT file_id FROM fulltext_doc", [], |r| r.get(0))
        .unwrap();
    let old: i64 = conn
        .query_row("SELECT id FROM fulltext_doc", [], |r| r.get(0))
        .unwrap();
    remove_file_docs(conn, source, Kind::File, f).unwrap();
    file_docs(conn, source, f, &["nouveau texte"]);
    let new: i64 = conn
        .query_row("SELECT id FROM fulltext_doc", [], |r| r.get(0))
        .unwrap();
    assert_eq!(old, new, "SQLite gives the id again");
    assert_eq!(found(conn, source, "ancien"), vec![]);
    assert_eq!(found(conn, source, "nouveau").len(), 1);
    // Saved: the removal does not take the new words.
    case.save().unwrap();
    assert_eq!(found(case.connection(), source, "nouveau").len(), 1);
    assert_eq!(found(case.connection(), source, "ancien"), vec![]);
}

#[test]
fn a_sources_newest_artifact_is_kept_as_rows_come_and_go() {
    let (_dir, case) = case();
    let conn = case.connection();
    let add = |source: i64, kind: &str| -> i64 {
        conn.execute(
            "INSERT INTO windows_artifact (source_id, kind, data, created_on) VALUES (?1, ?2, '{}', 'x')",
            params![source, kind],
        )
        .unwrap();
        conn.last_insert_rowid()
    };
    let head = |source: i64| heads(conn, source).unwrap()[2];
    assert_eq!(head(1), None);
    let a = add(1, "a");
    let b = add(1, "b");
    let other = add(2, "a");
    assert_eq!((head(1), head(2)), (Some(b), Some(other)));
    // The newest kind gone: the other's newest is the head.
    conn.execute("DELETE FROM windows_artifact WHERE id = ?1", [b])
        .unwrap();
    assert_eq!(head(1), Some(a));
    // Soft-deleted then live again.
    conn.execute(
        "UPDATE windows_artifact SET deleted_on = 'x' WHERE id = ?1",
        [a],
    )
    .unwrap();
    assert_eq!(head(1), None);
    conn.execute(
        "UPDATE windows_artifact SET deleted_on = NULL WHERE id = ?1",
        [a],
    )
    .unwrap();
    assert_eq!(head(1), Some(a));
    // A case from before the column gets it filled from the rows.
    conn.execute("UPDATE artifact_count SET head = 0", [])
        .unwrap();
    crate::case::schema::add_artifact_heads(conn).unwrap();
    assert_eq!((head(1), head(2)), (Some(a), Some(other)));
}

/// The artefact rows are read a page at a time by kind, each once whatever the
/// pages' size, wherever their file is among the others; and what the index
/// holds of them is told by counting: the journals apart, nothing when a run
/// was cut short.
#[test]
fn artefacts_are_paged_by_kind_and_what_is_indexed_of_them_is_known() {
    let (_d, case) = case();
    let conn = case.connection();
    let (f1, f2) = (file(conn, 1, "a:1", "/1", 1), file(conn, 1, "a:2", "/2", 1));
    // Written across the files, so ids do not follow them.
    for i in 0..30 {
        let origin = [Some(f2), None, Some(f1)][i % 3];
        let kind = ["prefetch", "macos.fsevents"][i / 15];
        conn.execute(
            "INSERT INTO windows_artifact (source_id, kind, occurred, title, data, origin_file_id, created_on)
             VALUES (1, ?1, '2026-01-01 00:00:00', ?2, '{}', ?3, 'now')",
            params![kind, format!("titre{i}"), origin],
        )
        .unwrap();
    }
    let kinds = artifact_kinds(conn, 1).unwrap();
    assert_eq!(
        kinds,
        [("prefetch".into(), 15), ("macos.fsevents".into(), 15)],
        "the journals last"
    );
    let read = |kind: &str, file: Option<i64>, page: usize| {
        let (mut out, mut after) = (Vec::new(), (0, 0));
        loop {
            let (docs, last) = artifact_docs(conn, 1, kind, file, after, page).unwrap();
            if docs.is_empty() {
                return out;
            }
            after = last;
            out.extend(docs);
        }
    };
    for page in [1, 2, 4, 5, 7, 100] {
        let docs = read("prefetch", None, page);
        let titles: HashSet<_> = docs.iter().map(|d| d.title.clone()).collect();
        assert_eq!((docs.len(), titles.len()), (15, 15), "pages of {page}");
        let of_file = read("prefetch", Some(f2), page);
        assert_eq!(of_file.len(), 5);
        assert!(of_file.iter().all(|d| d.file_id == f2));
    }

    let long = "ab ".repeat(MAX_ARTIFACT_CHARS);
    // In a list of its own or not.
    for secret in [serde_json::json!(long), serde_json::json!([long, 7])] {
        let mut words = String::new();
        let row = serde_json::json!({"secret": secret, "service": "agenda"});
        json_text(&row, &mut words);
        let (short, _) = words.split_once("ab ab").unwrap();
        assert!(short.contains("agenda\n"), "a long value hides no other");
    }

    let state = || {
        let c = covered(conn, 1).unwrap();
        (c.artifacts, c.journals)
    };
    assert_eq!(state(), (false, false));
    let prefetch = read("prefetch", None, 100);
    add(conn, &prefetch[..7]).unwrap();
    assert_eq!(state(), (false, false), "cut short");
    add(conn, &prefetch[7..]).unwrap();
    assert_eq!(state(), (false, false), "no run says it is whole");
    let head = heads(conn, 1).unwrap()[2].unwrap();
    record_run(conn, 1, Kind::Artifact, head).unwrap();
    assert_eq!(state(), (true, false));
    assert_eq!(journals(conn).unwrap(), (15, false));
    let events = read("macos.fsevents", None, 100);
    add(conn, &events[..7]).unwrap();
    assert_eq!(state(), (false, false), "cut short in the journals");
    add(conn, &events[7..]).unwrap();
    assert_eq!(state(), (true, true));
    assert_eq!(journals(conn).unwrap(), (15, true));

    // As many rows added since as there are journals: not taken for a run
    // without them.
    for i in 0..15 {
        conn.execute(
            "INSERT INTO windows_artifact (source_id, kind, title, data, created_on)
             VALUES (1, 'prefetch', ?1, '{}', 'now')",
            [format!("plus{i}")],
        )
        .unwrap();
    }
    assert_eq!(state(), (false, false), "rows added since");

    // A word's artefacts come as the places to read.
    let m = matching(&in_hand(conn), 1, "titre0").unwrap();
    assert_eq!(m.artifacts, HashSet::from([("prefetch".to_string(), f2)]));
    assert!(m.docs.is_empty() && !m.messengers);
    let hit = search(
        conn,
        &Query {
            text: "titre0".into(),
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap()
    .0;
    assert_eq!(resolve(conn, hit).unwrap()[0].name, "titre0");

    // Removed: nor is a run said to have covered them.
    record_run(conn, 1, Kind::Artifact, 30).unwrap();
    remove_kind(conn, 1, Kind::Artifact).unwrap();
    let runs: i64 = conn
        .query_row("SELECT COUNT(*) FROM fulltext_run", [], |r| r.get(0))
        .unwrap();
    assert_eq!(runs, 0);
}

/// A search commits what was just indexed while the case is saved: Windows refused one the
/// list of segments the other was reading, a few times in a hundred.
#[test]
fn a_search_goes_on_while_the_words_are_committed() {
    const TIMES: i64 = if cfg!(windows) { 60 } else { 8 };
    let dir = tempfile::tempdir().unwrap();
    let words = words::Words::open(&dir.path().join("case.words")).unwrap();
    std::thread::scope(|threads| {
        for thread in 0..2 {
            let words = &words;
            threads.spawn(move || {
                for k in 0..TIMES {
                    words.add(thread * 100 + k, ["", "", "word", ""]).unwrap();
                    match thread {
                        0 => words.refresh().unwrap(),
                        _ => words.commit(k as u64).unwrap(),
                    }
                }
            });
        }
    });
    assert_eq!(words.count(), 2 * TIMES as u64);
}
