use std::collections::BTreeMap;

use super::*;
use crate::case::artifact_query::Sort;
use crate::case::mail::{
    self, ensure_account, ensure_folder, ensure_profile, insert_messages, thread_source,
};
use crate::case::parts::in_hand;

fn setup() -> (tempfile::TempDir, crate::case::Case, i64, i64, i64) {
    let (dir, case, source, file) = super::super::mail::tests::case_with_file();
    let conn = case.connection();
    let profile = ensure_profile(conn, source, "thunderbird", "/p").unwrap();
    let account = ensure_account(conn, profile, "pop.x.org").unwrap();
    let inbox = ensure_folder(conn, account, "INBOX", Some(file)).unwrap();
    let other = ensure_folder(conn, account, "Sent", None).unwrap();
    let m = super::super::mail::tests::msg;
    let mut deleted = m(5, "gone", "<g@x>", "", "2024-01-05 10:00:00");
    deleted.deleted = true;
    deleted.summary.status = 0x0009;
    insert_messages(
        conn,
        source,
        inbox,
        file,
        &[
            m(0, "Invoice", "<a@x>", "", "2024-01-01 10:00:00"),
            m(1, "Re: Invoice", "<b@x>", "<a@x>", "2024-01-02 10:00:00"),
            m(
                2,
                "Re: Re: Invoice",
                "<c@x>",
                "<b@x>",
                "2024-01-03 10:00:00",
            ),
            m(3, "Lunch", "<d@x>", "", "2024-01-04 10:00:00"),
            m(4, "Invoice", "<e@x>", "", "2024-01-06 10:00:00"),
            deleted,
        ],
    )
    .unwrap();
    insert_messages(
        conn,
        source,
        other,
        file,
        &[m(0, "Sent one", "<s@x>", "", "2024-01-07 10:00:00")],
    )
    .unwrap();
    assert_eq!(thread_source(conn, source).unwrap(), 7);
    (dir, case, inbox, profile, source)
}

fn subjects(conn: &Connection, scope: Scope, q: &MailQuery) -> Vec<String> {
    let ids = matching_ids(&in_hand(conn), scope, q).unwrap();
    rows_by_ids(conn, &ids)
        .unwrap()
        .into_iter()
        .map(|r| r.subject)
        .collect()
}

fn query(json: serde_json::Value) -> MailQuery {
    serde_json::from_value(json).unwrap()
}

#[test]
fn the_list_is_filtered_searched_sorted_and_grouped_by_the_case() {
    let (_dir, case, inbox, profile, _) = setup();
    let conn = case.connection();
    let all = MailQuery::default();
    // The folder's own messages, oldest first.
    assert_eq!(
        subjects(conn, Scope::Folder(inbox), &all),
        [
            "Invoice",
            "Re: Invoice",
            "Re: Re: Invoice",
            "Lunch",
            "gone",
            "Invoice"
        ]
    );
    assert_eq!(subjects(conn, Scope::Profile(profile), &all).len(), 7);
    assert_eq!(scope_state(conn, Scope::Folder(inbox)).unwrap().0, 6);

    let f = |v| subjects(conn, Scope::Folder(inbox), &query(v));
    // Deleted messages are told apart and can be isolated.
    assert_eq!(
        f(serde_json::json!({"filters":[{"column":"state","kind":"set","excluded":["active"]}]})),
        ["gone"]
    );
    assert_eq!(f(serde_json::json!({"search":"LUNCH"})), ["Lunch"]);
    // Text mode and NOT.
    assert_eq!(
        f(serde_json::json!({"filters":[{"column":"subject","kind":"text","text":"Re:","mode":"starts"}]})).len(),
        2
    );
    assert_eq!(
        f(serde_json::json!({"filters":[{"column":"subject","kind":"text","text":"invoice","mode":"exact","not":true}]})).len(),
        4
    );
    // A date range and a size range.
    assert_eq!(
        f(
            serde_json::json!({"filters":[{"column":"date","kind":"date","from":"2024-01-02","to":"2024-01-03"}]})
        ),
        ["Re: Invoice", "Re: Re: Invoice"]
    );
    assert_eq!(
        f(serde_json::json!({"filters":[{"column":"size","kind":"number","min":903,"max":904}]}))
            .len(),
        2
    );
    // Sorted by subject, descending.
    let sorted = MailQuery {
        query: Query {
            sort: Some(Sort {
                column: "subject".into(),
                desc: true,
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        subjects(conn, Scope::Folder(inbox), &sorted)[0],
        "Re: Re: Invoice"
    );

    // Discussions: newest first, the replies folded into the first message.
    let threaded = MailQuery {
        threaded: true,
        ..Default::default()
    };
    let ids = matching_ids(&in_hand(conn), Scope::Folder(inbox), &threaded).unwrap();
    let rows = rows_by_ids(conn, &ids).unwrap();
    assert_eq!(
        rows.iter().map(|r| r.subject.as_str()).collect::<Vec<_>>(),
        ["Invoice", "gone", "Lunch", "Invoice"],
        "the first message of each discussion, the newest discussion first"
    );
    let old = rows.last().unwrap();
    assert_eq!(
        old.thread_count, 3,
        "the first Invoice opens a discussion of three"
    );
    assert_eq!(rows[0].thread_count, 1);
    // Open it: its replies follow it, indented.
    let opened = MailQuery {
        threaded: true,
        expanded: vec![old.id],
        ..Default::default()
    };
    let ids = matching_ids(&in_hand(conn), Scope::Folder(inbox), &opened).unwrap();
    let rows = rows_by_ids(conn, &ids).unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| (r.subject.as_str(), r.thread_depth))
            .collect::<Vec<_>>(),
        [
            ("Invoice", 0),
            ("gone", 0),
            ("Lunch", 0),
            ("Invoice", 0),
            ("Re: Invoice", 1),
            ("Re: Re: Invoice", 2)
        ]
    );
    // A filter keeps the discussions holding a match: a lone message, or the
    // first message of a discussion whose reply matches (opened, it is whole).
    let filtered = MailQuery {
        threaded: true,
        query: Query {
            search: "lunch".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(subjects(conn, Scope::Folder(inbox), &filtered), ["Lunch"]);
    let in_reply = |expanded: Vec<i64>| MailQuery {
        threaded: true,
        expanded,
        query: Query {
            search: "re: re:".into(),
            ..Default::default()
        },
    };
    assert_eq!(
        subjects(conn, Scope::Folder(inbox), &in_reply(vec![])),
        ["Invoice"]
    );
    assert_eq!(
        subjects(conn, Scope::Folder(inbox), &in_reply(vec![old.id])),
        ["Invoice", "Re: Invoice", "Re: Re: Invoice"]
    );

    // What a value-list filter offers.
    let values = column_values(conn, Scope::Folder(inbox)).unwrap();
    assert!(values["state"].contains(&("deleted".to_string(), 1)));
    assert!(values["status"].contains(&("expunged".to_string(), 1)));
    let _ = mail::tree(conn).unwrap();
    let _: BTreeMap<String, Vec<(String, u64)>> = values;
}

#[test]
fn the_whole_case_is_a_scope_like_any_other() {
    // `Scope::All` binds a parameter its condition must use: unused, SQLite
    // refuses the statement and the list of every message failed.
    let (_dir, case, inbox, profile, _) = setup();
    let conn = case.connection();
    // Seven messages in all: the deleted one is still a message of the case.
    let all = scope_state(conn, Scope::All).unwrap().0;
    assert_eq!(all, scope_state(conn, Scope::Profile(profile)).unwrap().0);
    assert!(all > scope_state(conn, Scope::Folder(inbox)).unwrap().0);
    let listing = listing(&in_hand(conn), Scope::All, &MailQuery::default()).unwrap();
    assert_eq!(listing.ids.len() as u64, all);
}

#[test]
fn a_discussions_message_count_reads_its_index() {
    // The count behind every row of a window: without the index each one
    // read every message of the case (5 s for a window on 39 000 messages).
    let (_dir, case, ..) = setup();
    let plan: String = case
        .connection()
        .query_row(
            "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM mail_message
             WHERE thread_id = ?1 AND deleted_on IS NULL",
            [1],
            |r| r.get(3),
        )
        .unwrap();
    assert!(plan.contains("idx_mail_message_thread"), "{plan}");
}

#[test]
fn a_case_from_before_the_thread_index_gets_it() {
    let dir = tempfile::tempdir().unwrap();
    let case = crate::case::Case::create(dir.path(), "MAIL-IDX", &BTreeMap::new(), None).unwrap();
    let path = case.path().to_path_buf();
    case.connection()
        .execute_batch("DROP INDEX idx_mail_message_thread")
        .unwrap();
    case.connection()
        .pragma_update(None, "user_version", 26)
        .unwrap();
    case.close(true).unwrap();
    let case = crate::case::Case::open(&path).unwrap();
    let version: i64 = case
        .connection()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, crate::case::schema::SCHEMA_VERSION);
    let index: i64 = case
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'idx_mail_message_thread'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(index, 1);
}

/// The values of the value-list columns as a scan of every message gives
/// them: what [`column_values`] (one `GROUP BY`) must equal.
fn column_values_by_scan(
    conn: &Connection,
    scope: Scope,
) -> std::collections::BTreeMap<String, Vec<(String, u64)>> {
    let mut counts: HashMap<&str, HashMap<String, u64>> = HashMap::new();
    walk(&in_hand(conn), scope, &select(MESSAGES), &mut |r| {
        let row = read_row(r)?;
        for col in ["status", "state", "pgp"] {
            let values = row.cell(col).values();
            let values = if values.is_empty() {
                vec![String::new()]
            } else {
                values
            };
            for v in values {
                *counts.entry(col).or_default().entry(v).or_default() += 1;
            }
        }
        Ok(())
    })
    .unwrap();
    counts
        .into_iter()
        .map(|(c, m)| {
            let mut v: Vec<_> = m.into_iter().collect();
            v.sort();
            (c.to_string(), v)
        })
        .collect()
}

#[test]
fn the_filter_values_by_sql_are_the_ones_a_scan_gives() {
    let (_dir, case, inbox, profile, _) = setup();
    let conn = case.connection();
    // Flags of every kind, a signed and an encrypted message, an undated one.
    conn.execute_batch(
        "UPDATE mail_message SET flags = 1 WHERE subject = 'Invoice';
         UPDATE mail_message SET flags = 1 | 2 | 4, pgp = 'signed' WHERE subject = 'Lunch';
         UPDATE mail_message SET flags = 8 | 65536, pgp = 'encrypted' WHERE subject = 'gone';",
    )
    .unwrap();
    for scope in [Scope::All, Scope::Profile(profile), Scope::Folder(inbox)] {
        assert_eq!(
            column_values(conn, scope).unwrap(),
            column_values_by_scan(conn, scope),
            "{scope:?}"
        );
    }
}

#[test]
fn a_messages_position_is_the_number_of_messages_ahead_of_it() {
    let (_dir, case, inbox, profile, _) = setup();
    let conn = case.connection();
    // An undated message goes last in the plain list, whatever its id.
    conn.execute(
        "UPDATE mail_message SET date = NULL WHERE subject = 'Lunch'",
        [],
    )
    .unwrap();
    for scope in [Scope::All, Scope::Profile(profile), Scope::Folder(inbox)] {
        let ids = matching_ids(&in_hand(conn), scope, &MailQuery::default()).unwrap();
        assert!(!ids.is_empty());
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(
                position(conn, scope, *id).unwrap(),
                Some(i as u64),
                "{scope:?} {id}"
            );
        }
    }
    // Not in the scope, or not a message.
    let other: i64 = conn
        .query_row(
            "SELECT id FROM mail_message WHERE folder_id <> ?1 LIMIT 1",
            [inbox],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(position(conn, Scope::Folder(inbox), other).unwrap(), None);
    assert_eq!(position(conn, Scope::All, 999_999).unwrap(), None);
}

/// The search box also finds a message by its body, once the content is indexed.
#[test]
fn the_search_looks_in_the_indexed_body_too() {
    use crate::case::fulltext::{self, Kind, NewDoc};
    let (_dir, case, _inbox, _profile, source) = setup();
    let conn = case.connection();
    let query_for = |text: &str| {
        query(serde_json::json!({
            "filters": [], "search": text, "sort": null, "threaded": false, "expanded": [], "tags": []
        }))
    };
    // Nothing indexed yet: the subject, people and so on only.
    assert!(subjects(conn, Scope::All, &query_for("zebrafish")).is_empty());
    // "Lunch" (seq 3) has a body that talks about zebrafish.
    let lunch = rows_by_ids(
        conn,
        &matching_ids(&in_hand(conn), Scope::All, &query_for("lunch")).unwrap(),
    )
    .unwrap()
    .remove(0);
    fulltext::add(
        conn,
        &[NewDoc {
            source_id: source,
            kind: Kind::Mail,
            file_id: lunch.file_id,
            reference: lunch.offset.to_string(),
            title: "Lunch".into(),
            people: String::new(),
            body: "we saw a Zebrafish at the aquarium".into(),
            files: String::new(),
            stored_text: None,
            seam: 0,
        }],
    )
    .unwrap();
    assert_eq!(
        subjects(conn, Scope::All, &query_for("zebrafish")),
        ["Lunch"]
    );
    // A word's start is enough, like the other columns; accents and case fold.
    assert_eq!(subjects(conn, Scope::All, &query_for("ZEBRA")), ["Lunch"]);
    assert!(subjects(conn, Scope::All, &query_for("giraffe")).is_empty());
}

/// `FORENSICS_MAIL_CASE=<copy of a case file>`: discussions under a search on
/// a real profile -- the heads shown, the time, the whole discussions kept.
#[test]
#[ignore = "needs a real case"]
fn real_discussions_under_a_search() {
    let Ok(path) = std::env::var("FORENSICS_MAIL_CASE") else {
        return;
    };
    let case = crate::case::Case::open(std::path::Path::new(&path)).unwrap();
    let conn = case.connection();
    let run = |threaded: bool, search: &str, expanded: Vec<i64>| {
        let q = MailQuery {
            threaded,
            expanded,
            query: Query {
                search: search.into(),
                ..Default::default()
            },
        };
        let started = std::time::Instant::now();
        let ids = matching_ids(&in_hand(conn), Scope::All, &q).unwrap();
        (ids, started.elapsed())
    };
    for word in ["facture", "re: re:", "zzzzzz"] {
        let (flat, t0) = run(false, word, vec![]);
        let (heads, t1) = run(true, word, vec![]);
        let rows = rows_by_ids(conn, &heads).unwrap();
        let in_heads: usize = rows.iter().map(|r| r.thread_count.max(1) as usize).sum();
        let (open, _) = run(true, word, heads.clone());
        println!(
            "{word:?}: {} matches flat ({t0:.1?}); {} discussions ({t1:.1?}) of {in_heads} messages; opened: {}",
            flat.len(),
            heads.len(),
            open.len()
        );
        // Every match is in a shown discussion once opened.
        let open: std::collections::HashSet<_> = open.into_iter().collect();
        assert!(flat.iter().all(|id| open.contains(id)));
        assert_eq!(open.len(), in_heads);
        assert!(heads.len() <= flat.len());
    }
}

/// A mailing list's recipients are kept once for all its messages, read back
/// whole, and go when no message has them any more.
#[test]
fn a_long_recipient_list_is_kept_once_and_read_back_whole() {
    let (_dir, case, inbox, _, source) = setup();
    let conn = case.connection();
    let file: i64 = conn
        .query_row("SELECT file_id FROM mail_message LIMIT 1", [], |r| r.get(0))
        .unwrap();
    let list = (0..40)
        .map(|i| format!("member{i}@list.example.org"))
        .collect::<Vec<_>>()
        .join(", ");
    let m = super::super::mail::tests::msg;
    let mut first = m(10, "To the list", "<l1@x>", "", "2024-02-01 10:00:00");
    first.summary.to = list.clone();
    first.summary.cc = list.clone();
    let mut second = m(11, "Again", "<l2@x>", "", "2024-02-02 10:00:00");
    second.summary.to = list.clone();
    insert_messages(conn, source, inbox, file, &[first, second]).unwrap();

    let lists: i64 = conn
        .query_row("SELECT COUNT(*) FROM mail_recipient_list", [], |r| r.get(0))
        .unwrap();
    assert_eq!(lists, 1);
    let ids: Vec<i64> = conn
        .prepare("SELECT id FROM mail_message WHERE message_id IN ('<l1@x>', '<l2@x>') ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let rows = rows_by_ids(conn, &ids).unwrap();
    assert_eq!(
        (rows[0].to.as_str(), rows[0].cc.as_str()),
        (list.as_str(), list.as_str())
    );
    assert_eq!(
        (rows[1].to.as_str(), rows[1].cc.as_str()),
        (list.as_str(), "")
    );
    // A short list stays in its row.
    let short: Option<String> = conn
        .query_row(
            "SELECT to_text FROM mail_message WHERE message_id = '<a@x>'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(short.is_some());

    mail::replace_source(conn, source).unwrap();
    let lists: i64 = conn
        .query_row("SELECT COUNT(*) FROM mail_recipient_list", [], |r| r.get(0))
        .unwrap();
    assert_eq!(lists, 0);
}

/// A v67 case's long recipient lists move out of their rows when it opens,
/// read back the same.
#[test]
fn a_v67_cases_long_recipient_lists_are_kept_once_when_it_opens() {
    let (_dir, mut case, _, _, _) = setup();
    let path = case.path().to_path_buf();
    let list = (0..40)
        .map(|i| format!("member{i}@list.example.org"))
        .collect::<Vec<_>>()
        .join(", ");
    let conn = case.connection();
    conn.execute("UPDATE mail_message SET to_text = ?1", [&list])
        .unwrap();
    conn.pragma_update(None, "user_version", 67).unwrap();
    case.save().unwrap();
    case.close(true).unwrap();

    let case = crate::case::Case::open(&path).unwrap();
    let conn = case.connection();
    let (kept, moved, lists): (i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(to_text), COUNT(to_list), (SELECT COUNT(*) FROM mail_recipient_list)
             FROM mail_message",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((kept, lists), (0, 1));
    assert!(moved > 1);
    let ids: Vec<i64> = conn
        .prepare("SELECT id FROM mail_message")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(rows_by_ids(conn, &ids)
        .unwrap()
        .iter()
        .all(|r| r.to == list));
    case.close(false).unwrap();
}

/// The list asked for a part at a time (three messages here) has every message of every
/// folder, dated or not, once; what it was made of changes with the messages and with their
/// discussions, whose ids are the same ones again.
#[test]
fn the_list_read_in_parts_is_whole_and_known_by_its_changes() {
    let (_dir, case, inbox, _, source) = setup();
    let conn = case.connection();
    let mut undated = super::super::mail::tests::msg(9, "undated", "<u@x>", "", "");
    undated.summary.date = None;
    let file = rows_by_ids(
        conn,
        &matching_ids(&in_hand(conn), Scope::All, &MailQuery::default()).unwrap(),
    )
    .unwrap()[0]
        .file_id;
    insert_messages(conn, source, inbox, file, &[undated]).unwrap();
    let lent = std::cell::Cell::new(0);
    let parts = |part: crate::case::parts::Part| {
        lent.set(lent.get() + 1);
        part(conn)
    };
    let all: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT id FROM mail_message ORDER BY date IS NULL, date, id")
            .unwrap();
        let ids = stmt.query_map([], |r| r.get(0)).unwrap();
        ids.collect::<Result<_, _>>().unwrap()
    };
    assert_eq!(
        matching_ids(&parts, Scope::All, &MailQuery::default()).unwrap(),
        all
    );
    assert!(lent.get() > 3, "{} parts", lent.get());
    let threaded = MailQuery {
        threaded: true,
        ..Default::default()
    };
    assert_eq!(
        listing(&parts, Scope::All, &threaded).unwrap().ids.len(),
        all.len()
    );

    let before = scope_state(conn, Scope::All).unwrap();
    assert_eq!(before.0, all.len() as u64);
    assert_eq!(scope_state(conn, Scope::All).unwrap().0, before.0);
    thread_source(conn, source).unwrap();
    let after = scope_state(conn, Scope::All).unwrap();
    assert!(after.0 == before.0 && after.1 > before.1);
}
