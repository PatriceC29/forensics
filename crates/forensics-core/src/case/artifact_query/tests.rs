//! The file browser's filter rules, ported (`fsColumns.ts`), and a query
//! over a real case table.

use std::collections::BTreeMap;

use serde_json::json;

use super::*;
use crate::case::parts::in_hand;
use crate::case::sources::{add_source, NewSource};
use crate::case::windows_artifacts::{insert, replace_kinds, NewArtifact};
use crate::case::Case;

fn text(kind: &str) -> Filter {
    Filter {
        kind: kind.into(),
        ..Default::default()
    }
}

#[test]
fn text_filters_follow_the_browser() {
    assert!(text_matches("abc", "xxABCxx", "contains"));
    assert!(text_matches("abc", "abcxx", "starts"));
    assert!(!text_matches("abc", "xabc", "starts"));
    assert!(text_matches("abc", "ABC", "exact"));
    assert!(!text_matches("abc", "abcd", "exact"));
    // With wildcards the whole value matches, "contains" included.
    assert!(text_matches("a*d", "abcd", "contains"));
    assert!(!text_matches("a*c", "abcd", "contains"));
    assert!(text_matches("a?c*", "abcd", "exact"));
    assert!(text_matches("a*", "abcd", "starts"));
    assert!(text_matches("*.EVTX", "Security.evtx", "contains"));
    assert!(text_matches("  ", "anything", "exact"));
    // Unicode lower-casing, like JavaScript's.
    assert!(text_matches("ÉVÉNEMENT", "un événement", "contains"));
}

#[test]
fn several_terms_any_or_all_and_regular_expressions() {
    let f = |text: &str, combine: Option<&str>| Filter {
        kind: "text".into(),
        text: text.into(),
        combine: combine.map(Into::into),
        ..Default::default()
    };
    let cell = |s: &str| Cell::Text(s.into());
    // One term per line; OR by default, AND with `all`.
    let two = f("invoice\n  lunch \n\n", None);
    assert!(matches(&two, &cell("Re: Invoice")));
    assert!(matches(&two, &cell("Lunch?")));
    assert!(!matches(&two, &cell("Sent one")));
    let both = f("inv\nre:", Some("all"));
    assert!(matches(&f("inv\nOICE", Some("all")), &cell("Invoice")));
    assert!(!matches(&f("inv\nlunch", Some("all")), &cell("Invoice")));
    // A term without text after `re:` matches everything; a bad one nothing.
    assert!(matches(&both, &cell("Invoice")));
    assert!(!matches(&f("re:(", None), &cell("Invoice")));
    // `re:` is unanchored, case-insensitive and keeps its escapes (`\D`).
    assert!(matches(&f("re:^inv\\w+e$", None), &cell("INVOICE")));
    assert!(matches(&f("re:\\D\\d{2}$", None), &cell("evt 42")));
    assert!(!matches(&f("re:\\D\\d{2}$", None), &cell("42")));
    // The mode and the wildcards still apply to the plain terms.
    let mixed = Filter {
        mode: Some("starts".into()),
        ..f("a*c\nre:xyz", None)
    };
    assert!(matches(&mixed, &cell("abcd")));
    assert!(matches(&mixed, &cell("1xyz")));
    assert!(!matches(&mixed, &cell("1abc")));
    // Inverted as a whole.
    let none = Filter {
        not: true,
        ..f("invoice\nlunch", None)
    };
    assert!(matches(&none, &cell("Sent one")));
    assert!(!matches(&none, &cell("Lunch")));
}

#[test]
fn number_date_set_and_not() {
    let n = |min, max| Filter {
        min,
        max,
        ..text("number")
    };
    assert!(matches(
        &n(Some(4624.0), Some(4624.0)),
        &Cell::Number(4624.0)
    ));
    assert!(!matches(&n(Some(4625.0), None), &Cell::Number(4624.0)));
    assert!(!matches(&n(Some(1.0), None), &Cell::Empty));
    assert!(matches(&n(None, None), &Cell::Empty));
    let not = Filter {
        not: true,
        ..n(None, Some(10.0))
    };
    assert!(matches(&not, &Cell::Number(4624.0)));

    let d = |from: &str, to: &str| Filter {
        from: from.into(),
        to: to.into(),
        ..text("date")
    };
    let when = Cell::Text("2023-11-14 22:13:20.1234567".into());
    assert!(matches(&d("2023-11-14", "2023-11-14"), &when));
    assert!(matches(&d("2023-11-14 22:13", ""), &when));
    assert!(!matches(&d("2023-11-15", ""), &when));
    assert!(!matches(&d("", "2023-11-13"), &when));
    assert!(!matches(
        &d("2023-01-01", ""),
        &Cell::Text("not a date".into())
    ));

    let set = |excluded: &[&str]| Filter {
        excluded: excluded.iter().map(|s| s.to_string()).collect(),
        ..text("set")
    };
    assert!(!matches(&set(&["System"]), &Cell::Text("System".into())));
    assert!(matches(&set(&["System"]), &Cell::Text("Security".into())));
    assert!(!matches(&set(&[""]), &Cell::Empty));
    // A list is hidden as soon as one of its values is excluded.
    let list = Cell::List(vec!["a".into(), "b".into()]);
    assert!(!matches(&set(&["a"]), &list));
    assert!(matches(&set(&["c"]), &list));
    assert!(!matches(&set(&["b", "c"]), &list));

    // A filter that keeps only some values hides the ones it never saw.
    let only = |kept: &[&str]| Filter {
        included: Some(kept.iter().map(|s| s.to_string()).collect()),
        ..text("set")
    };
    assert!(matches(&only(&["images"]), &Cell::Text("images".into())));
    assert!(!matches(&only(&["images"]), &Cell::Text("unknown".into())));
    assert!(!matches(&only(&["images"]), &Cell::Empty));
    assert!(matches(&only(&["images", ""]), &Cell::Empty));
    assert!(matches(&only(&["b"]), &list));
    assert!(!matches(&only(&["c"]), &list));
    // Nothing kept: nothing shown, and the filter is active all the same.
    assert!(!matches(&only(&[]), &Cell::Text("images".into())));
    assert!(active(&only(&[])));
}

#[test]
fn sorting_keeps_empty_cells_last_and_numbers_natural() {
    let t = |s: &str| Cell::Text(s.into());
    assert_eq!(compare(&t("file10"), &t("file9"), false), Ordering::Greater);
    assert_eq!(compare(&t("B"), &t("a"), false), Ordering::Greater);
    // Accents are folded, as the browser's collator does: é sorts with e.
    assert_eq!(
        compare(&t("événement"), &t("evenement"), false),
        Ordering::Equal
    );
    assert_eq!(compare(&t("Écart"), &t("zèbre"), false), Ordering::Less);
    assert_eq!(compare(&t("Straße"), &t("strasse"), false), Ordering::Equal);
    assert_eq!(compare(&Cell::Empty, &t("a"), false), Ordering::Greater);
    assert_eq!(compare(&Cell::Empty, &t("a"), true), Ordering::Greater);
    assert_eq!(
        compare(&Cell::Number(9.0), &Cell::Number(10.0), true),
        Ordering::Greater
    );
}

fn case_with_rows() -> (tempfile::TempDir, Case) {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "QUERY", &BTreeMap::new(), None).unwrap();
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
    let ev = |id: u32, channel: &str, when: Option<&str>, user: Option<&str>| {
        let mut data = BTreeMap::new();
        data.insert("event_id".to_string(), json!(id));
        data.insert("channel".to_string(), json!(channel));
        data.insert("details".to_string(), json!([format!("Id={id}")]));
        NewArtifact {
            kind: "event_logs".into(),
            user: user.map(String::from),
            occurred: when.map(String::from),
            data,
            origin_path: Some(format!("/Windows/System32/winevt/Logs/{channel}.evtx")),
            origin_locator: Some(format!("record {id}")),
            ..Default::default()
        }
    };
    insert(
        conn,
        source,
        &[
            ev(4624, "Security", Some("2024-01-02 10:00:00"), Some("alice")),
            ev(7045, "System", Some("2024-01-01 09:00:00"), None),
            ev(4625, "Security", None, Some("bob")),
            ev(104, "System", Some("2024-01-03 08:00:00"), None),
        ],
    )
    .unwrap();
    (dir, case)
}

fn ids_of(conn: &Connection, q: &Query) -> Vec<u64> {
    let ids = matching_ids(&in_hand(conn), "event_logs", q).unwrap();
    rows_by_ids(conn, &ids)
        .unwrap()
        .into_iter()
        .map(|r| r.data["event_id"].as_u64().unwrap())
        .collect()
}

#[test]
fn a_query_filters_searches_and_sorts_in_the_case() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    // Default order: by date, undated rows last.
    assert_eq!(ids_of(conn, &Query::default()), [7045, 4624, 104, 4625]);

    let only_security = Query {
        filters: vec![Filter {
            column: "channel".into(),
            excluded: vec!["System".into()],
            ..text("set")
        }],
        ..Default::default()
    };
    assert_eq!(ids_of(conn, &only_security), [4624, 4625]);

    let range = Query {
        filters: vec![Filter {
            column: "event_id".into(),
            min: Some(4000.0),
            max: Some(5000.0),
            ..text("number")
        }],
        sort: Some(Sort {
            column: "event_id".into(),
            desc: true,
        }),
        ..Default::default()
    };
    assert_eq!(ids_of(conn, &range), [4625, 4624]);

    // The search box looks in every column, the common ones included.
    let search = |s: &str| Query {
        search: s.into(),
        ..Default::default()
    };
    assert_eq!(ids_of(conn, &search("ALICE")), [4624]);
    assert_eq!(ids_of(conn, &search("id=104")), [104]);
    assert_eq!(ids_of(conn, &search("disk.e01")).len(), 4);
    // A column's name is in the stored JSON, not in any cell: no match.
    assert!(ids_of(conn, &search("channel")).is_empty());
    // A word the interface translates: the whole value it stands for, in any column.
    let by_word = |w: &str| Query {
        words: vec![w.into()],
        ..search("mot traduit")
    };
    assert_eq!(
        ids_of(conn, &by_word("Security")),
        ids_of(conn, &only_security)
    );
    assert!(ids_of(conn, &by_word("Secu")).is_empty());
    // Text JSON escapes is searched without the raw shortcut.
    assert!(ids_of(conn, &search("a\"b")).is_empty());

    let by_user = Query {
        sort: Some(Sort {
            column: "row.user".into(),
            desc: false,
        }),
        ..Default::default()
    };
    // Rows without a user last, otherwise in date order.
    assert_eq!(ids_of(conn, &by_user), [4624, 4625, 7045, 104]);

    // Value lists: the channel has two values, the user three (one empty).
    let values = column_values(&in_hand(conn), "event_logs", 25).unwrap();
    assert_eq!(
        values["channel"],
        [("Security".to_string(), 2), ("System".to_string(), 2)]
    );
    assert_eq!(values["row.user"][0], (String::new(), 2));
    assert!(!column_values(&in_hand(conn), "event_logs", 1)
        .unwrap()
        .contains_key("channel"));

    // One source's rows, or every source's but some (a phone backup's rows are
    // under its own node).
    assert_eq!(
        ids_of(
            conn,
            &Query {
                source: Some(1),
                ..Default::default()
            }
        )
        .len(),
        4
    );
    assert!(ids_of(
        conn,
        &Query {
            exclude_sources: vec![1],
            ..Default::default()
        }
    )
    .is_empty());
    assert_eq!(
        ids_of(
            conn,
            &Query {
                exclude_sources: vec![99],
                ..Default::default()
            }
        )
        .len(),
        4
    );

    // A run replacing the kind changes what a cached result is checked against.
    let before = kind_state(conn, "event_logs").unwrap();
    assert_eq!(before.0, 4);
    let source = 1;
    replace_kinds(conn, source, &["event_logs"]).unwrap();
    let after = kind_state(conn, "event_logs").unwrap();
    assert_eq!(after.0, 0);
    assert_ne!(after.1, before.1);
    assert!(
        matching_ids(&in_hand(conn), "event_logs", &Query::default())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_plain_page_is_read_from_the_index_in_the_full_order() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    let full = matching_ids(&in_hand(conn), "event_logs", &Query::default()).unwrap();
    assert_eq!(full.len(), 4);
    for offset in 0..5u64 {
        for limit in 1..5u64 {
            let want: Vec<i64> = full
                .iter()
                .skip(offset as usize)
                .take(limit as usize)
                .copied()
                .collect();
            assert_eq!(
                plain_page_ids(conn, "event_logs", offset, limit).unwrap(),
                want,
                "{offset} {limit}"
            );
        }
    }
    for (at, id) in full.iter().enumerate() {
        assert_eq!(
            plain_position(conn, "event_logs", *id).unwrap(),
            Some(at as u64)
        );
    }
    assert_eq!(plain_position(conn, "prefetch", full[0]).unwrap(), None);
}

/// The two kinds of [`many_rows`], and a column of numbers of each.
const NUMBERS: [(&str, &str); 2] = [("event_logs", "event_id"), ("prefetch", "run_count")];

/// Rows of three sources (the last one deleted) and two kinds, one of them a small
/// part of the table: dates many share, or none; rows removed here and there.
fn many_rows(conn: &Connection) -> [i64; 3] {
    let sources = [0, 1, 2].map(|i| {
        let source = NewSource {
            host_id: 1,
            display_name: &format!("s{i}"),
            backend_kind: "raw_image",
            origin_path: Some(&format!("/tmp/s{i}.dd")),
            ..Default::default()
        };
        add_source(conn, &source).unwrap()
    });
    for n in 0..500u64 {
        let r = n.wrapping_mul(2_654_435_761) >> 5;
        let (kind, column) = NUMBERS[usize::from(r % 11 == 0)];
        let row = NewArtifact {
            kind: kind.into(),
            occurred: (r % 5 > 0).then(|| format!("2024-01-0{} 10:00:00", r % 5)),
            data: BTreeMap::from([(column.to_string(), json!(r % 17))]),
            ..Default::default()
        };
        insert(conn, sources[(r / 11 % 3) as usize], &[row]).unwrap();
    }
    conn.execute_batch(&format!(
        "DELETE FROM windows_artifact WHERE id % 7 = 0;
         UPDATE windows_artifact SET deleted_on = 'now' WHERE id % 13 = 0;
         UPDATE source SET deleted_on = 'now' WHERE id = {};",
        sources[2]
    ))
    .unwrap();
    sources
}

#[test]
fn a_question_asked_in_parts_gives_what_the_whole_table_says() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    let sources = many_rows(conn);
    let lent = std::cell::Cell::new(0);
    let parts = |part: &mut dyn FnMut(&Connection) -> Result<(), CaseError>| {
        lent.set(lent.get() + 1);
        part(conn)
    };
    for (kind, column) in NUMBERS {
        // (id, source, number), in the natural order.
        let all: Vec<(i64, i64, i64)> = conn
            .prepare(&format!(
                "SELECT id, source_id, data ->> '$.{column}' FROM windows_artifact
                 WHERE kind = ?1 AND deleted_on IS NULL AND source_id <> ?2
                 ORDER BY occurred IS NULL, occurred, source_id, id"
            ))
            .unwrap()
            .query_map(params![kind, sources[2]], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(all.len() > 20);
        let check = |query: Query, mut want: Vec<(i64, i64, i64)>| {
            if let Some(s) = &query.sort {
                want.sort_by_key(|r| if s.desc { -r.2 } else { r.2 });
            }
            let want: Vec<i64> = want.iter().map(|r| r.0).collect();
            lent.set(0);
            assert_eq!(matching_ids(&parts, kind, &query).unwrap(), want);
            assert!(lent.get() > want.len() / ROWS, "{} lent", lent.get());
            assert_eq!(matching_ids(&in_hand(conn), kind, &query).unwrap(), want);
        };
        let small = Filter {
            column: column.into(),
            max: Some(8.0),
            ..text("number")
        };
        for desc in [None, Some(false), Some(true)] {
            let sort = desc.map(|desc| Sort {
                column: column.into(),
                desc,
            });
            let query = |filters| Query {
                filters,
                sort: sort.clone(),
                ..Default::default()
            };
            check(query(vec![]), all.clone());
            let few = all.iter().copied().filter(|r| r.2 <= 8).collect();
            check(query(vec![small.clone()]), few);
            let one = Query {
                source: Some(sources[1]),
                ..query(vec![])
            };
            let others = Query {
                exclude_sources: vec![sources[1]],
                ..query(vec![])
            };
            let (mine, rest): (Vec<_>, Vec<_>) = all.iter().partition(|r| r.1 == sources[1]);
            check(one, mine);
            check(others, rest);
        }
        let ids: Vec<i64> = all.iter().map(|r| r.0).collect();
        assert_eq!(plain_page_ids(conn, kind, 0, 10_000).unwrap(), ids);
        let values = column_values(&parts, kind, 100).unwrap();
        let counted: u64 = values["row.source"].iter().map(|(_, n)| n).sum();
        assert_eq!(counted, all.len() as u64);
    }
}

#[test]
fn rows_are_removed_in_parts_with_what_the_index_held_of_them() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    let sources = many_rows(conn);
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    conn.execute_batch(
        "INSERT INTO fulltext_doc (source_id, kind, ref, title, chars, created_on)
           SELECT source_id, 'artifact', id, '', 1, 'x' FROM windows_artifact;
         INSERT INTO fulltext_run (source_id, kind, through, indexed_on)
           SELECT id, 'artifact', 1, 'x' FROM source;",
    )
    .unwrap();
    let docs = |source: i64| {
        count(&format!(
            "SELECT COUNT(*) FROM fulltext_doc WHERE source_id = {source}"
        ))
    };
    let clear = |kind: &str| {
        let mut n = 0;
        while crate::case::windows_artifacts::clear_some(conn, sources[0], |k| k == kind).unwrap() {
            n += 1;
        }
        n
    };
    // Nothing of these kinds: what the index holds is still right.
    let (mine, others) = (docs(sources[0]), docs(sources[1]));
    assert!(mine > 0 && others > 0);
    assert_eq!(clear("jump_lists"), 0);
    replace_kinds(conn, sources[0], &["jump_lists"]).unwrap();
    assert_eq!(docs(sources[0]), mine);
    assert!(clear("event_logs") > 10);
    assert_eq!((docs(sources[0]), docs(sources[1])), (0, others));
    let left = |of: &str| {
        count(&format!(
            "SELECT COUNT(*) FROM windows_artifact WHERE kind = 'event_logs' AND {of}"
        ))
    };
    let live = format!("source_id = {} AND deleted_on IS NULL", sources[0]);
    assert_eq!(left(&live), 0);
    // What an earlier version only marked deleted goes with the last word.
    assert!(left(&format!("source_id = {}", sources[0])) > 0);
    replace_kinds(conn, sources[0], &["event_logs"]).unwrap();
    assert_eq!(left(&format!("source_id = {}", sources[0])), 0);
    assert!(left(&format!("source_id = {}", sources[1])) > 0);
    assert!(count("SELECT COUNT(*) FROM windows_artifact WHERE kind = 'prefetch'") > 0);
}

#[test]
fn the_counts_follow_every_write() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    let state = |k: &str| kind_state(conn, k).unwrap();
    let (rows, changes) = state("event_logs");
    assert_eq!(rows, 4);
    assert_eq!(live_counts(conn, "event_logs").unwrap(), (4, 3));
    // A soft delete, then a hard one: fewer rows, and a new state each time.
    conn.execute(
        "UPDATE windows_artifact SET deleted_on = 'now' WHERE occurred IS NULL",
        [],
    )
    .unwrap();
    let (rows, after_soft) = state("event_logs");
    assert_eq!((rows, live_counts(conn, "event_logs").unwrap().1), (3, 3));
    assert_ne!(after_soft, changes);
    conn.execute(
        "DELETE FROM windows_artifact WHERE id = (SELECT MAX(id) FROM windows_artifact WHERE occurred IS NOT NULL)",
        [],
    )
    .unwrap();
    assert_eq!(state("event_logs").0, 2);
    assert_eq!(live_counts(conn, "event_logs").unwrap(), (2, 2));
    // Deleting a soft-deleted row changes nothing counted.
    conn.execute(
        "DELETE FROM windows_artifact WHERE deleted_on IS NOT NULL",
        [],
    )
    .unwrap();
    assert_eq!(state("event_logs").0, 2);
    assert_eq!(
        crate::case::windows_artifacts::kind_counts(conn).unwrap()["event_logs"],
        2
    );
    // A deleted source's rows are not counted.
    conn.execute("UPDATE source SET deleted_on = 'now'", [])
        .unwrap();
    assert_eq!(state("event_logs").0, 0);
    assert!(crate::case::windows_artifacts::kind_counts(conn)
        .unwrap()
        .is_empty());
}

#[test]
fn a_column_equal_to_the_title_is_stored_once_and_read_back_exactly() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    let source: i64 = conn
        .query_row("SELECT MIN(id) FROM source", [], |r| r.get(0))
        .unwrap();
    let visit = |title: Option<&str>, value: Option<serde_json::Value>| {
        let mut data = BTreeMap::from([("url".to_string(), json!("https://a/"))]);
        if let Some(v) = value {
            data.insert("title".to_string(), v);
        }
        NewArtifact {
            kind: "browsers.history".into(),
            title: title.map(String::from),
            data,
            ..Default::default()
        }
    };
    insert(
        conn,
        source,
        &[
            visit(Some("Accueil"), Some(json!("Accueil"))),
            visit(Some("https://a/"), Some(json!("Autre"))),
            visit(Some("https://a/"), None),
            visit(Some("x"), Some(serde_json::Value::Null)),
        ],
    )
    .unwrap();
    // A row written before: its column is there, read as it is.
    conn.execute(
        "INSERT INTO windows_artifact (source_id, kind, title, data, created_on)
         VALUES (?1, 'browsers.history', 'Vieux', '{\"title\":\"Vieux\"}', 'x')",
        [source],
    )
    .unwrap();
    let stored: Vec<String> = conn
        .prepare("SELECT data FROM windows_artifact WHERE kind = 'browsers.history' ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(stored[0], r#"{"title":null,"url":"https://a/"}"#);
    assert_eq!(stored[3], r#"{"url":"https://a/"}"#);
    let ids = matching_ids(&in_hand(conn), "browsers.history", &Query::default()).unwrap();
    let rows = rows_by_ids(conn, &ids).unwrap();
    let titles: Vec<Option<&str>> = rows
        .iter()
        .map(|r| r.data.get("title").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(
        titles,
        [Some("Accueil"), Some("Autre"), None, None, Some("Vieux")]
    );
    // A filter on the column sees the title put back.
    let accueil = Query {
        filters: vec![Filter {
            column: "title".into(),
            text: "accueil".into(),
            ..text("text")
        }],
        ..Default::default()
    };
    assert_eq!(
        matching_ids(&in_hand(conn), "browsers.history", &accueil).unwrap(),
        [ids[0]]
    );
}

#[test]
fn an_origin_path_that_is_its_files_own_is_read_from_the_file() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    let source: i64 = conn
        .query_row("SELECT MIN(id) FROM source", [], |r| r.get(0))
        .unwrap();
    conn.execute(
        "INSERT INTO file_ref (id, source_id, address, path) VALUES (77, ?1, 'x:77', '/Users/a/History')",
        [source],
    )
    .unwrap();
    let row = |path: &str| NewArtifact {
        kind: "prefetch".into(),
        title: Some(path.into()),
        origin_file_id: Some(77),
        origin_path: Some(path.into()),
        ..Default::default()
    };
    insert(
        conn,
        source,
        &[row("/Users/a/History"), row("/Users/a/History:stream")],
    )
    .unwrap();
    let stored: Vec<Option<String>> = conn
        .prepare("SELECT origin_path FROM windows_artifact WHERE kind = 'prefetch' ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(stored, [None, Some("/Users/a/History:stream".to_string())]);
    let want = [Some("/Users/a/History"), Some("/Users/a/History:stream")];
    let ids = matching_ids(&in_hand(conn), "prefetch", &Query::default()).unwrap();
    let paged: Vec<_> = rows_by_ids(conn, &ids)
        .unwrap()
        .into_iter()
        .map(|r| r.origin_path)
        .collect();
    assert_eq!(paged.iter().map(|p| p.as_deref()).collect::<Vec<_>>(), want);
    let listed: Vec<_> = crate::case::windows_artifacts::list(conn, "prefetch", None)
        .unwrap()
        .into_iter()
        .map(|r| r.origin_path)
        .collect();
    assert_eq!(listed, paged);
    let doc = crate::case::fulltext::artifact_doc(conn, ids[0])
        .unwrap()
        .unwrap();
    assert_eq!(doc.files, "/Users/a/History");
    // A filter on the origin column sees it too.
    let origin = Query {
        filters: vec![Filter {
            column: "row.origin".into(),
            text: "/users/a/history".into(),
            mode: Some("exact".into()),
            ..text("text")
        }],
        ..Default::default()
    };
    assert_eq!(
        matching_ids(&in_hand(conn), "prefetch", &origin).unwrap(),
        [ids[0]]
    );
}

/// A battery level says what it was read from in a `source` of its own: filtered and counted as such, apart from
/// the case's source.
#[test]
fn an_artefacts_own_column_is_not_the_common_one_of_that_name() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    let level = |from: &str| NewArtifact {
        kind: "android.battery_levels".into(),
        data: BTreeMap::from([("source".to_string(), json!(from))]),
        ..Default::default()
    };
    insert(conn, 1, &[level("usage.db"), level("turbo.db")]).unwrap();
    let kept = |column: &str, wanted: &str| {
        let filter = Filter {
            column: column.into(),
            text: wanted.into(),
            ..text("text")
        };
        let query = Query {
            filters: vec![filter],
            ..Default::default()
        };
        matching_ids(&in_hand(conn), "android.battery_levels", &query)
            .unwrap()
            .len()
    };
    assert_eq!((kept("source", "usage"), kept("source", "disk")), (1, 0));
    assert_eq!((kept(SOURCE, "disk"), kept(SOURCE, "usage")), (2, 0));
    let values = column_values(&in_hand(conn), "android.battery_levels", 25).unwrap();
    assert_eq!(values["source"].len(), 2);
    assert_eq!(values[SOURCE], [("disk.E01".to_string(), 2)]);
    // No artefact has a column named as a common one is.
    let columns = crate::artifacts::CATALOG.iter().flat_map(|d| d.columns);
    assert!(columns
        .into_iter()
        .all(|c| ![USER, SOURCE, ORIGIN, LOCATOR].contains(&c.id)));
}

#[test]
fn an_fsevents_path_stored_as_the_title_reads_back_as_its_column() {
    let (_dir, case) = case_with_rows();
    let conn = case.connection();
    let source: i64 = conn
        .query_row("SELECT MIN(id) FROM source", [], |r| r.get(0))
        .unwrap();
    let event = |path: &str| NewArtifact {
        kind: "macos.fsevents".into(),
        title: Some(path.into()),
        data: BTreeMap::from([("item".to_string(), json!("file"))]),
        ..Default::default()
    };
    insert(conn, source, &[event("/a/one.txt"), event("/b/two.txt")]).unwrap();
    let path_filter = Query {
        filters: vec![Filter {
            column: "fs_path".into(),
            text: "/b/".into(),
            ..text("text")
        }],
        ..Default::default()
    };
    let ids = matching_ids(&in_hand(conn), "macos.fsevents", &path_filter).unwrap();
    let rows = rows_by_ids(conn, &ids).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].data["fs_path"], "/b/two.txt");
    let listed = crate::case::windows_artifacts::list(conn, "macos.fsevents", None).unwrap();
    assert_eq!(listed[0].data["fs_path"], "/a/one.txt");
    // Not stored twice.
    let stored: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM windows_artifact WHERE data LIKE '%fs_path%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, 0);
}

/// `FORENSICS_CASE_DB=<case>.sqlite` `FORENSICS_KIND=<kind>`: how long a
/// real table takes to order (plain, sorted both ways, searched) and to give
/// a page at the start and at the far end -- what scrolling asks of the case.
#[test]
#[ignore]
fn real_table_timings() {
    use std::time::Instant;
    let (Ok(db), Ok(kind)) = (
        std::env::var("FORENSICS_CASE_DB"),
        std::env::var("FORENSICS_KIND"),
    ) else {
        return;
    };
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    let sort = |column: &str, desc| Query {
        sort: Some(Sort {
            column: column.into(),
            desc,
        }),
        ..Default::default()
    };
    let searched = Query {
        search: "error".into(),
        ..Default::default()
    };
    for (what, q) in [
        ("plain", Query::default()),
        ("sorted by time", sort("time", false)),
        ("sorted by time, descending", sort("time", true)),
        ("searched", searched),
    ] {
        let t = Instant::now();
        let ids = matching_ids(&in_hand(&conn), &kind, &q).unwrap();
        let ordered = t.elapsed();
        let page = |at: usize| {
            let t = Instant::now();
            let end = (at + 200).min(ids.len());
            let rows = rows_by_ids(&conn, &ids[at.min(end)..end]).unwrap();
            (rows.len(), t.elapsed())
        };
        println!(
            "{what}: {} ids in {ordered:?}; page 0 {:?}; page at the middle {:?}; last page {:?}",
            ids.len(),
            page(0),
            page(ids.len() / 2),
            page(ids.len().saturating_sub(200)),
        );
    }
}
