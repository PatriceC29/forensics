use std::collections::BTreeMap;

use super::*;
use crate::case::mail::{
    ensure_account, ensure_folder, ensure_profile, insert_messages, replace_source,
};
use crate::case::tags::resolve_tag;
use crate::case::windows_artifacts::{insert, replace_kinds, NewArtifact};

fn artifact(title: &str, locator: &str) -> NewArtifact {
    NewArtifact {
        kind: "prefetch".into(),
        occurred: Some("2024-01-02 03:04:05".into()),
        title: Some(title.into()),
        origin_locator: Some(locator.into()),
        data: BTreeMap::new(),
        ..Default::default()
    }
}

fn ids(conn: &Connection, source: i64) -> Vec<i64> {
    let mut stmt = conn
        .prepare("SELECT id FROM windows_artifact WHERE source_id = ?1 AND deleted_on IS NULL ORDER BY id")
        .unwrap();
    stmt.query_map([source], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// By its date, or by its file for one without a date: never by reading its whole kind.
#[test]
fn a_mark_finds_its_artefact_by_date_or_by_file() {
    let (_dir, case, source, file) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    let undated = NewArtifact {
        occurred: None,
        origin_file_id: Some(file),
        ..artifact("A", "a")
    };
    insert(
        conn,
        source,
        &[artifact("B", "b"), undated, artifact("C", "c")],
    )
    .unwrap();
    let marked = &ids(conn, source)[..2];
    let tag = resolve_tag(conn, "x", None).unwrap();
    for id in marked {
        tag_artifact(conn, *id, tag).unwrap();
    }
    let found = |kind| artifact_ids_with_tags(conn, kind, &[tag]).unwrap();
    assert_eq!(found("prefetch"), marked.iter().copied().collect());
    assert!(found("jump_lists").is_empty());
    assert_eq!(list_artifacts_by_tag(conn, tag).unwrap().len(), 2);
    let sql = format!("EXPLAIN QUERY PLAN {}", marked_artifacts("t.tag_id = 1"));
    let mut stmt = conn.prepare(&sql).unwrap();
    let plan: Vec<String> = stmt
        .query_map([], |r| r.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let plan = plan.join("\n");
    assert!(plan.contains("occurred=?"), "{plan}");
    assert!(plan.contains("<expr>=?"), "{plan}");
}

#[test]
fn an_artefact_mark_survives_a_run_that_replaces_the_row() {
    let (_dir, case, source, _) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    insert(
        conn,
        source,
        &[artifact("CMD.EXE", "a"), artifact("NOTEPAD.EXE", "b")],
    )
    .unwrap();
    let first = ids(conn, source);
    let tag = resolve_tag(conn, "à voir", None).unwrap();
    tag_artifact(conn, first[1], tag).unwrap();
    // Idempotent.
    tag_artifact(conn, first[1], tag).unwrap();
    let tags = artifact_tags_of(conn, &first).unwrap();
    assert!(!tags.contains_key(&first[0]));
    assert_eq!(tags[&first[1]].len(), 1);
    assert_eq!(tags[&first[1]][0].name, "à voir");

    // A new run replaces the rows (an id may be taken again): the mark is the
    // row's, never the id's.
    replace_kinds(conn, source, &["prefetch"]).unwrap();
    insert(
        conn,
        source,
        &[artifact("CMD.EXE", "a"), artifact("NOTEPAD.EXE", "b")],
    )
    .unwrap();
    let second = ids(conn, source);
    let listed = list_artifacts_by_tag(conn, tag).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, second[1]);
    assert_eq!(listed[0].title.as_deref(), Some("NOTEPAD.EXE"));
    assert_eq!(listed[0].tags.len(), 1);

    // Removed, then applied again.
    untag_artifact(conn, second[1], tag).unwrap();
    assert!(list_artifacts_by_tag(conn, tag).unwrap().is_empty());
    tag_artifact(conn, second[1], tag).unwrap();
    assert_eq!(list_artifacts_by_tag(conn, tag).unwrap().len(), 1);

    // A deleted tag takes its marks out of the lists.
    crate::case::tags::soft_delete_tag(conn, tag).unwrap();
    assert!(list_artifacts_by_tag(conn, tag).unwrap().is_empty());
    assert!(artifact_tags_of(conn, &second).unwrap().is_empty());
}

#[test]
fn a_message_mark_survives_a_run_that_replaces_the_row() {
    let (_dir, case, source, file) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    let profile = ensure_profile(conn, source, "thunderbird", "/p").unwrap();
    let account = ensure_account(conn, profile, "pop.x.org").unwrap();
    let inbox = ensure_folder(conn, account, "INBOX", Some(file)).unwrap();
    let m = crate::case::mail::tests::msg;
    let messages = [
        m(0, "Invoice", "<a@x>", "", "2024-01-01 10:00:00"),
        m(1, "Lunch", "<b@x>", "", "2024-01-02 10:00:00"),
    ];
    insert_messages(conn, source, inbox, file, &messages).unwrap();
    let message_ids = |conn: &Connection| -> Vec<i64> {
        let mut stmt = conn
            .prepare("SELECT id FROM mail_message WHERE deleted_on IS NULL ORDER BY offset")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let first = message_ids(conn);
    let tag = resolve_tag(conn, "preuve", None).unwrap();
    tag_message(conn, first[0], tag).unwrap();
    assert_eq!(
        message_tags_of(conn, &first).unwrap()[&first[0]][0].name,
        "preuve"
    );

    // The Mail treatment replaces the source's rows: same offsets (an id may be
    // taken again -- the mark is the row's, never the id's).
    replace_source(conn, source).unwrap();
    let profile = ensure_profile(conn, source, "thunderbird", "/p").unwrap();
    let account = ensure_account(conn, profile, "pop.x.org").unwrap();
    let inbox = ensure_folder(conn, account, "INBOX", Some(file)).unwrap();
    insert_messages(conn, source, inbox, file, &messages).unwrap();
    let second = message_ids(conn);
    let listed = list_messages_by_tag(conn, tag).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, second[0]);
    assert_eq!(listed[0].subject, "Invoice");
    assert_eq!(listed[0].folder_path, "INBOX");

    untag_message(conn, second[0], tag).unwrap();
    assert!(list_messages_by_tag(conn, tag).unwrap().is_empty());
}

#[test]
fn a_source_reset_takes_the_marks_of_its_derived_rows_with_it() {
    let (_dir, case, source, file) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    insert(conn, source, &[artifact("CMD.EXE", "a")]).unwrap();
    let profile = ensure_profile(conn, source, "thunderbird", "/p").unwrap();
    let account = ensure_account(conn, profile, "pop.x.org").unwrap();
    let inbox = ensure_folder(conn, account, "INBOX", Some(file)).unwrap();
    insert_messages(
        conn,
        source,
        inbox,
        file,
        &[crate::case::mail::tests::msg(
            0,
            "x",
            "<a@x>",
            "",
            "2024-01-01 10:00:00",
        )],
    )
    .unwrap();
    let tag = resolve_tag(conn, "t", None).unwrap();
    tag_artifact(conn, ids(conn, source)[0], tag).unwrap();
    let message: i64 = conn
        .query_row("SELECT id FROM mail_message", [], |r| r.get(0))
        .unwrap();
    tag_message(conn, message, tag).unwrap();
    crate::case::reset::reset_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let count = |t: &str| -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!((count("artifact_tag"), count("mail_tag")), (0, 0));
}

#[test]
fn a_case_from_before_these_tags_gets_their_tables() {
    let dir = tempfile::tempdir().unwrap();
    let case = crate::case::Case::create(dir.path(), "ITEM-TAGS", &BTreeMap::new(), None).unwrap();
    let path = case.path().to_path_buf();
    case.connection()
        .execute_batch("DROP TABLE artifact_tag; DROP TABLE mail_tag;")
        .unwrap();
    case.connection()
        .pragma_update(None, "user_version", 27)
        .unwrap();
    case.close(true).unwrap();
    let case = crate::case::Case::open(&path).unwrap();
    let conn = case.connection();
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, crate::case::schema::SCHEMA_VERSION);
    for table in ["artifact_tag", "mail_tag"] {
        let n: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }
    for index in [
        "idx_mail_tag_message",
        "idx_artifact_tag_row",
        "idx_mail_message_position",
        "idx_windows_artifact_origin",
        "idx_mail_message_summary",
        "idx_mail_message_order",
    ] {
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = ?1",
                [index],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1, "{index}");
    }
}

#[test]
fn the_page_lookups_use_the_mark_indexes() {
    let (_dir, case, ..) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    let plan = |sql: &str| -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let artifacts = plan(
        "SELECT a.id FROM windows_artifact a
         JOIN artifact_tag t ON t.source_id = a.source_id AND t.kind = a.kind
           AND t.origin_file_id = COALESCE(a.origin_file_id, 0)
           AND t.origin_locator = COALESCE(a.origin_locator, '')
           AND t.occurred = COALESCE(a.occurred, '') AND t.title = COALESCE(a.title, '')
         WHERE a.id IN (1,2,3) AND t.deleted_on IS NULL",
    );
    assert!(artifacts.contains("idx_artifact_tag_row"), "{artifacts}");
    let mail = plan(
        "SELECT m.id FROM mail_message m
         JOIN mail_tag t ON t.file_id = m.file_id AND t.offset = m.offset
         WHERE m.id IN (1,2,3) AND t.deleted_on IS NULL",
    );
    assert!(mail.contains("idx_mail_tag_message"), "{mail}");
    // The other way round, from the marks to the rows.
    let marked_messages = plan(
        "SELECT m.id FROM mail_tag t
         JOIN mail_message m ON m.file_id = t.file_id AND m.offset = t.offset
         WHERE t.tag_id = 1 AND t.deleted_on IS NULL AND m.deleted_on IS NULL",
    );
    assert!(
        marked_messages.contains("idx_mail_message_position"),
        "{marked_messages}"
    );
    let marked_artifacts = plan(
        "SELECT a.id FROM artifact_tag t
         JOIN windows_artifact a ON t.source_id = a.source_id AND t.kind = a.kind
           AND t.origin_file_id = COALESCE(a.origin_file_id, 0)
           AND t.origin_locator = COALESCE(a.origin_locator, '')
           AND t.occurred = COALESCE(a.occurred, '') AND t.title = COALESCE(a.title, '')
         WHERE t.tag_id = 1 AND t.deleted_on IS NULL AND a.deleted_on IS NULL",
    );
    assert!(
        marked_artifacts.contains("idx_windows_artifact_origin"),
        "{marked_artifacts}"
    );
    // Messenger messages: the tags of a page by the mark index, and from the
    // marks to their messages by the row index.
    let messenger = plan(
        "SELECT m.id FROM messenger_message m
         JOIN messenger_chat c ON c.id = m.chat_id
         JOIN messenger_account a ON a.id = c.account_id
         JOIN messenger_tag t ON t.file_id = a.file_id AND t.row_id = m.row_id
         WHERE m.id IN (1,2,3) AND t.deleted_on IS NULL",
    );
    assert!(
        messenger.contains("idx_messenger_tag_message"),
        "{messenger}"
    );
    let marked_messenger = plan(
        "SELECT m.id FROM messenger_tag t
         JOIN messenger_account a ON a.file_id = t.file_id
         JOIN messenger_chat c ON c.account_id = a.id
         JOIN messenger_message m ON m.chat_id = c.id AND m.row_id = t.row_id
         WHERE t.tag_id = 1 AND t.deleted_on IS NULL AND m.deleted_on IS NULL",
    );
    assert!(
        marked_messenger.contains("idx_messenger_message_row")
            || marked_messenger.contains("idx_messenger_message_chat"),
        "{marked_messenger}"
    );
}

/// Prints the plans of the page queries (a probe, not a check).
#[test]
#[ignore]
fn probe_item_tag_plans() {
    let (_dir, case, ..) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    for sql in [
        "SELECT a.id, tag.id FROM windows_artifact a
         JOIN artifact_tag t ON t.source_id = a.source_id AND t.kind = a.kind
           AND t.origin_file_id = COALESCE(a.origin_file_id, 0)
           AND t.origin_locator = COALESCE(a.origin_locator, '')
           AND t.occurred = COALESCE(a.occurred, '') AND t.title = COALESCE(a.title, '')
         JOIN tag ON tag.id = t.tag_id
         WHERE a.id IN (1,2,3) AND t.deleted_on IS NULL",
        "SELECT m.id FROM mail_message m
         JOIN mail_tag t ON t.file_id = m.file_id AND t.offset = m.offset
         WHERE m.id IN (1,2,3) AND t.deleted_on IS NULL",
    ] {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        println!("PLAN {plan:?}");
    }
}

/// What a page of 500 messages costs to get its tags when 50 000 messages are
/// marked (`FORENSICS` probe, run with `--ignored --nocapture`).
#[test]
#[ignore]
fn probe_tag_lookup_cost_with_many_marks() {
    let (_dir, case, source, file) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    let profile = ensure_profile(conn, source, "thunderbird", "/p").unwrap();
    let account = ensure_account(conn, profile, "pop.x.org").unwrap();
    let inbox = ensure_folder(conn, account, "INBOX", Some(file)).unwrap();
    let m = crate::case::mail::tests::msg;
    let messages: Vec<_> = (0..60_000u32)
        .map(|i| m(i, "s", &format!("<{i}@x>"), "", "2024-01-01 10:00:00"))
        .collect();
    insert_messages(conn, source, inbox, file, &messages).unwrap();
    let tag = resolve_tag(conn, "t", None).unwrap();
    conn.execute(
        "INSERT INTO mail_tag (tag_id, source_id, file_id, offset, tagged_on)
         SELECT ?1, source_id, file_id, offset, 'x' FROM mail_message LIMIT 50000",
        [tag],
    )
    .unwrap();
    let ids: Vec<i64> = (1..=500).collect();
    let t = std::time::Instant::now();
    let tags = message_tags_of(conn, &ids).unwrap();
    println!(
        "TAGS page of 500: {:?} ({} tagged)",
        t.elapsed(),
        tags.len()
    );
    let t = std::time::Instant::now();
    let listed = list_messages_by_tag(conn, tag).unwrap();
    println!("TAGS list of {}: {:?}", listed.len(), t.elapsed());
}

/// Prints the plan of `scope_state` (a probe).
#[test]
#[ignore]
fn probe_scope_state_plan() {
    let (_dir, case, ..) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    let sql = "SELECT COUNT(*), COALESCE(MAX(m.id), 0) FROM mail_message m
         JOIN mail_folder f ON f.id = m.folder_id JOIN mail_account a ON a.id = f.account_id
         WHERE m.deleted_on IS NULL AND f.deleted_on IS NULL AND a.deleted_on IS NULL AND ?1 = 0";
    let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
    let plan: Vec<String> = stmt
        .query_map([0], |r| r.get::<_, String>(3))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    println!("PLAN {plan:?}");
}

#[test]
fn a_table_can_be_filtered_by_tag() {
    use crate::case::artifact_query::{matching_ids, Query};
    use crate::case::mail_query::{self, MailQuery};
    use crate::case::parts::in_hand;
    let (_dir, case, source, file) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    insert(
        conn,
        source,
        &[
            artifact("CMD.EXE", "loc-a"),
            artifact("NOTEPAD.EXE", "loc-b"),
            artifact("CALC.EXE", "loc-c"),
        ],
    )
    .unwrap();
    let rows = ids(conn, source);
    let (seen, urgent) = (
        resolve_tag(conn, "vu", None).unwrap(),
        resolve_tag(conn, "urgent", None).unwrap(),
    );
    tag_artifact(conn, rows[0], seen).unwrap();
    tag_artifact(conn, rows[1], urgent).unwrap();
    tag_artifact(conn, rows[2], seen).unwrap();
    tag_artifact(conn, rows[2], urgent).unwrap();
    let with = |tags: &[i64]| Query {
        tags: tags.to_vec(),
        ..Default::default()
    };
    // No filter: every row. One tag, or any of two (a row once).
    assert_eq!(
        matching_ids(&in_hand(conn), "prefetch", &with(&[]))
            .unwrap()
            .len(),
        3
    );
    let mut by_seen = matching_ids(&in_hand(conn), "prefetch", &with(&[seen])).unwrap();
    by_seen.sort();
    assert_eq!(by_seen, [rows[0], rows[2]]);
    assert_eq!(
        matching_ids(&in_hand(conn), "prefetch", &with(&[seen, urgent]))
            .unwrap()
            .len(),
        3
    );
    // With a search too, and an untouched tag that marks nothing.
    let narrowed = Query {
        tags: vec![seen],
        search: "loc-c".into(),
        ..Default::default()
    };
    assert_eq!(
        matching_ids(&in_hand(conn), "prefetch", &narrowed).unwrap(),
        [rows[2]]
    );
    let nothing = resolve_tag(conn, "rien", None).unwrap();
    assert!(matching_ids(&in_hand(conn), "prefetch", &with(&[nothing]))
        .unwrap()
        .is_empty());
    // Another kind has none of these rows.
    assert!(matching_ids(&in_hand(conn), "jump_lists", &with(&[seen]))
        .unwrap()
        .is_empty());
    // The marks' state moves with every mark, so a cached result is not kept.
    let before = marks_state(conn).unwrap();
    untag_artifact(conn, rows[0], seen).unwrap();
    assert_ne!(marks_state(conn).unwrap(), before);

    // Mail.
    let profile = ensure_profile(conn, source, "thunderbird", "/p").unwrap();
    let account = ensure_account(conn, profile, "pop.x.org").unwrap();
    let inbox = ensure_folder(conn, account, "INBOX", Some(file)).unwrap();
    let m = crate::case::mail::tests::msg;
    insert_messages(
        conn,
        source,
        inbox,
        file,
        &[
            m(0, "Invoice", "<a@x>", "", "2024-01-01 10:00:00"),
            m(1, "Lunch", "<b@x>", "", "2024-01-02 10:00:00"),
        ],
    )
    .unwrap();
    let lunch: i64 = conn
        .query_row(
            "SELECT id FROM mail_message WHERE subject = 'Lunch'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    tag_message(conn, lunch, seen).unwrap();
    let query = MailQuery {
        query: Query {
            tags: vec![seen],
            ..Default::default()
        },
        // Discussions need a plain list: a tag filter shows the messages one by one.
        threaded: true,
        ..Default::default()
    };
    let listed =
        mail_query::matching_ids(&in_hand(conn), crate::case::mail::Scope::All, &query).unwrap();
    assert_eq!(listed, [lunch]);
}

#[test]
fn many_rows_are_tagged_in_one_go_or_not_at_all() {
    let (_dir, case, source, _) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    insert(
        conn,
        source,
        &[artifact("A", "a"), artifact("B", "b"), artifact("C", "c")],
    )
    .unwrap();
    let rows = ids(conn, source);
    let tag = resolve_tag(conn, "lot", None).unwrap();
    tag_artifacts(conn, &rows, tag).unwrap();
    assert_eq!(artifact_tags_of(conn, &rows).unwrap().len(), 3);
    untag_artifacts(conn, &rows[..2], tag).unwrap();
    assert_eq!(list_artifacts_by_tag(conn, tag).unwrap().len(), 1);
    // A row that doesn't exist: nothing at all is written.
    let other = resolve_tag(conn, "autre", None).unwrap();
    assert!(tag_artifacts(conn, &[rows[0], rows[1], 999_999], other).is_err());
    assert!(list_artifacts_by_tag(conn, other).unwrap().is_empty());
    // The case is still usable after the undone savepoint.
    tag_artifacts(conn, &rows[..1], other).unwrap();
    assert_eq!(list_artifacts_by_tag(conn, other).unwrap().len(), 1);
}

#[test]
fn the_mail_summaries_are_counted_from_their_indexes() {
    let (_dir, case, ..) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    let plan = |sql: &str| -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let values = plan(
        "SELECT folder_id, flags, deleted, pgp, COUNT(*) FROM mail_message
         WHERE deleted_on IS NULL GROUP BY folder_id, flags, deleted, pgp",
    );
    assert!(values.contains("idx_mail_message_summary"), "{values}");
    let ahead = plan(
        "SELECT COUNT(*) FROM mail_message m
         WHERE m.deleted_on IS NULL AND m.folder_id = 1 AND m.date < 'x'",
    );
    assert!(ahead.contains("idx_mail_message_order"), "{ahead}");
    let same = plan(
        "SELECT COUNT(*) FROM mail_message m
         WHERE m.deleted_on IS NULL AND m.folder_id = 1 AND m.date = 'x' AND m.id < 5",
    );
    assert!(same.contains("idx_mail_message_order"), "{same}");
}

#[test]
fn search_results_are_marked_until_their_source_is_reset() {
    use crate::case::{fulltext::Kind, raw_search, text_search};
    let (_dir, case, source, file) = crate::case::mail::tests::case_with_file();
    let conn = case.connection();
    let raw = raw_search::create(
        conn,
        &raw_search::NewRawSearch {
            query: "secret",
            kind: "text",
            case_sensitive: false,
            encodings: "utf-8",
            sources: "s",
        },
    )
    .unwrap();
    let hit = |offset| raw_search::NewRawHit {
        source_id: source,
        offset,
        length: 6,
        encodings: "utf-8".into(),
        context: b"secret".to_vec(),
        context_start: offset,
        volume_id: None,
        file_id: None,
        file_offset: None,
        place: raw_search::Place::Outside,
        decrypted: false,
    };
    raw_search::add_hits(conn, raw, &[hit(10), hit(20)]).unwrap();
    let raw_ids: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT id FROM raw_search_hit ORDER BY offset")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let (_, terms) = text_search::create(conn, &["secret".into()], "file", "s", false).unwrap();
    text_search::add_hit(
        conn,
        &text_search::NewHit {
            term_id: terms[0],
            kind: Kind::File,
            source_id: source,
            file_id: file,
            reference: "",
            title: "a.txt",
            matches: 1,
            contexts: &[],
        },
    )
    .unwrap();
    let text_id: i64 = conn
        .query_row("SELECT id FROM text_search_hit", [], |r| r.get(0))
        .unwrap();

    let tag = resolve_tag(conn, "à voir", None).unwrap();
    tag_search_hits(conn, SearchHitKind::Raw, &raw_ids[1..], tag).unwrap();
    tag_search_hits(conn, SearchHitKind::Text, &[text_id], tag).unwrap();
    // A result that doesn't exist: nothing is written.
    assert!(tag_search_hits(conn, SearchHitKind::Raw, &[raw_ids[0], 9999], tag).is_err());
    let tags = search_hit_tags_of(conn, SearchHitKind::Raw, &raw_ids).unwrap();
    assert!(!tags.contains_key(&raw_ids[0]));
    assert_eq!(tags[&raw_ids[1]][0].name, "à voir");
    assert_eq!(
        search_hits_by_tag(conn, tag).unwrap(),
        (vec![raw_ids[1]], vec![text_id])
    );

    // What the tag view lists and lands on.
    let raw_rows = raw_search::hits_by_ids(conn, &[raw_ids[1]]).unwrap();
    assert_eq!((raw_rows[0].search_id, raw_rows[0].offset), (raw, 20));
    let text_rows = text_search::hits_by_ids(conn, &[text_id]).unwrap();
    assert_eq!(
        (text_rows[0].term_id, text_rows[0].term.as_str()),
        (terms[0], "secret")
    );
    assert_eq!(
        text_search::position_of(conn, terms[0], text_id).unwrap(),
        Some(0)
    );

    // The tables' filters, sort and tag filter over the results.
    let query = |json: serde_json::Value| -> crate::case::artifact_query::Query {
        serde_json::from_value(json).unwrap()
    };
    let raw_q = |json| {
        raw_search::matching_ids(&crate::case::parts::in_hand(conn), raw, &query(json)).unwrap()
    };
    assert_eq!(
        raw_q(serde_json::json!({ "sort": { "column": "offset", "desc": true } })),
        vec![raw_ids[1], raw_ids[0]]
    );
    assert_eq!(
        raw_q(
            serde_json::json!({ "filters": [{ "column": "offset", "kind": "number", "min": 15 }] })
        ),
        vec![raw_ids[1]]
    );
    assert_eq!(
        raw_q(serde_json::json!({ "tags": [tag] })),
        vec![raw_ids[1]]
    );
    assert_eq!(
        raw_q(serde_json::json!({ "search": "nothing" })),
        Vec::<i64>::new()
    );
    let text_q = |json| {
        text_search::matching_ids(&crate::case::parts::in_hand(conn), terms[0], &query(json))
            .unwrap()
    };
    assert_eq!(
        text_q(
            serde_json::json!({ "filters": [{ "column": "origin", "kind": "set", "excluded": ["file"] }] })
        ),
        Vec::<i64>::new()
    );
    let name = text_rows[0].found.name.clone();
    assert_eq!(text_q(serde_json::json!({ "search": name })), vec![text_id]);

    untag_search_hits(conn, SearchHitKind::Text, &[text_id], tag).unwrap();
    assert_eq!(search_hits_by_tag(conn, tag).unwrap().1, Vec::<i64>::new());
    // A deleted search's results leave the tag's list.
    raw_search::delete(conn, raw).unwrap();
    assert_eq!(search_hits_by_tag(conn, tag).unwrap().0, Vec::<i64>::new());

    // A source removed from the case: its results are no longer shown.
    crate::case::sources::soft_delete(conn, source).unwrap();
    assert_eq!(text_search::hit_count(conn, terms[0]).unwrap(), 0);
    assert!(text_search::hits_by_ids(conn, &[text_id])
        .unwrap()
        .is_empty());
    assert_eq!(text_search::list(conn).unwrap()[0].terms[0].items, 0);
    assert!(raw_search::hits_by_ids(conn, &raw_ids).unwrap().is_empty());

    crate::case::reset::reset_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let marks: i64 = conn
        .query_row("SELECT COUNT(*) FROM search_tag", [], |r| r.get(0))
        .unwrap();
    assert_eq!(marks, 0);
}

/// A case from before the searches (v32) gets, step by step, their tables,
/// their marks and the index of a term's items in the order shown.
#[test]
fn a_case_from_before_the_searches_gets_their_tables() {
    let dir = tempfile::tempdir().unwrap();
    let case = crate::case::Case::create(dir.path(), "SEARCH", &BTreeMap::new(), None).unwrap();
    let path = case.path().to_path_buf();
    case.connection()
        .execute_batch(
            "DROP TABLE fulltext_run; DROP TABLE search_tag; DROP TABLE text_search_match; DROP TABLE text_search_hit;
             DROP TABLE text_search_term; DROP TABLE text_search;
             DROP TABLE raw_search_hit; DROP TABLE raw_search;",
        )
        .unwrap();
    case.connection()
        .pragma_update(None, "user_version", 32)
        .unwrap();
    case.close(true).unwrap();
    let case = crate::case::Case::open(&path).unwrap();
    let conn = case.connection();
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, crate::case::schema::SCHEMA_VERSION);
    for name in [
        "raw_search",
        "raw_search_hit",
        "text_search",
        "text_search_term",
        "text_search_hit",
        "text_search_match",
        "search_tag",
        "fulltext_run",
        "idx_search_tag_hit",
        "idx_text_search_hit_order",
    ] {
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = ?1",
                [name],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1, "{name}");
    }
    let decrypted: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('raw_search_hit') WHERE name = 'decrypted'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(decrypted, 1);
}

/// A term's page and a landing go through the index of the order shown,
/// never sorting all of the term's items.
#[test]
fn a_terms_items_are_read_in_order_from_their_index() {
    let (_dir, case, _, _) = crate::case::mail::tests::case_with_file();
    let plan: String = case
        .connection()
        .prepare(
            "EXPLAIN QUERY PLAN SELECT h.id FROM text_search_hit h
             JOIN source s ON s.id = h.source_id AND s.deleted_on IS NULL
             WHERE h.term_id = 1 ORDER BY h.matches DESC, h.id LIMIT 500",
        )
        .unwrap()
        .query_map([], |r| r.get::<_, String>(3))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join(" | ");
    assert!(plan.contains("idx_text_search_hit_order"), "{plan}");
    assert!(!plan.contains("TEMP B-TREE"), "{plan}");
}
