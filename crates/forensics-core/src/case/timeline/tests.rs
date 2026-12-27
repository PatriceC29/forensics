use std::collections::{BTreeMap, HashMap};

use rusqlite::params;

use super::build::{self, Builder, Cursor, State};
use super::dates::tests::{at, text};
use super::dates::{Odd, DAY};
use super::query::{By, Event, Filter, Refs, Window};
use super::zones::{self, Zone};
use super::*;
use crate::case::file_refs::{upsert_files, NewFile};
use crate::case::windows_artifacts::{self, NewArtifact};
use crate::case::Case;

fn paris() -> Zone {
    Zone::new(Some("Europe/Paris")).unwrap()
}

fn everything() -> Window {
    Window::new(at("1980-01-01"), at("2100-01-01"))
}

struct Fixture {
    dir: tempfile::TempDir,
    case: Case,
    source: i64,
}

fn file(address: &str, dates: [Option<&str>; 3]) -> NewFile {
    let name = address.rsplit(':').next().unwrap();
    NewFile {
        address: address.into(),
        name: name.into(),
        path: format!("/Users/ana/{name}"),
        created: dates[0].map(String::from),
        modified: dates[1].map(String::from),
        accessed: dates[2].map(String::from),
        ..Default::default()
    }
}

fn artifact(kind: &str, title: &str, data: serde_json::Value) -> NewArtifact {
    NewArtifact {
        kind: kind.into(),
        title: Some(title.into()),
        user: Some("ben".into()),
        data: serde_json::from_value(data).unwrap(),
        ..Default::default()
    }
}

impl Fixture {
    fn new() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "T-1", &BTreeMap::new(), None).unwrap();
        let host = crate::case::hosts::create_host(case.connection(), "PC-A").unwrap();
        let source = crate::case::sources::add_source(
            case.connection(),
            &crate::case::sources::NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        Fixture { dir, case, source }
    }

    fn index(&self) -> Index {
        Index::open(&self.dir.path().join("index.sqlite")).unwrap()
    }

    fn build(&self, index: &Index, family: Family) -> u64 {
        build_all(self.case.connection(), index, self.source, family)
    }

    fn state(&self, index: &Index, family: Family) -> Option<State> {
        build::coverage(self.case.connection(), &index.built().unwrap())
            .unwrap()
            .into_iter()
            .find(|p| p.family == family)
            .map(|p| p.state)
    }
}

fn build_all(conn: &Connection, index: &Index, source: i64, family: Family) -> u64 {
    let mut builder = Builder::new(index).unwrap();
    builder.begin(conn, source, family).unwrap();
    builder.clear().unwrap();
    let mut cursor = Cursor::new(conn, source, family).unwrap();
    let now = at("2026-12-22 12:00:00");
    while !cursor.done() {
        let rows = build::read_chunk(conn, source, family, &mut cursor, now).unwrap();
        builder.add(rows).unwrap();
    }
    let n = builder.finish().unwrap();
    builder.close();
    n
}

/// Files over three years with UTC and local clocks, piles of equal dates and
/// the hours the clocks change.
fn many_files() -> Vec<NewFile> {
    let mut files = Vec::new();
    for i in 0..900i64 {
        let when = |step: i64| text(at("2025-01-01 00:00:00") + (i * step) % (700 * DAY));
        let prefix = if i % 3 == 0 { "fat" } else { "ntfs" };
        let (a, b) = (when(77_777), when(1_234_567));
        let c = match i % 5 {
            0 => text(at("2026-03-29 01:50:00") + i * 7 % 4_500),
            1 => text(at("2026-10-25 01:50:00") + i * 11 % 7_000),
            _ => "2026-06-01 08:00:00".to_string(),
        };
        files.push(file(
            &format!("{prefix}:{i}"),
            [Some(&a), Some(&b), Some(&c)],
        ));
    }
    files
}

#[test]
fn what_another_clock_dated_is_told() {
    let f = Fixture::new();
    let conn = f.case.connection();
    conn.execute_batch(&format!(
        "INSERT INTO messenger_account(id, source_id, app) VALUES (1, {}, 'whatsapp');
         INSERT INTO messenger_chat(id, account_id, key, kind) VALUES (1, 1, 'lea', 'direct');
         INSERT INTO messenger_message(chat_id, row_id, from_me, sent, kind, body) VALUES
             (1, 1, 0, '2026-01-02 03:04:05', 'text', 'received'),
             (1, 2, 1, '2026-01-02 03:05:05', 'text', 'sent');",
        f.source
    ))
    .unwrap();
    let on_a_mac = serde_json::json!({
        "timestamp": "2026-01-02 03:06:05", "read": "2026-01-02 03:07:05", "direction": "received",
    });
    let rows = [artifact("macos.messages", "on a Mac", on_a_mac)];
    windows_artifacts::insert(conn, f.source, &rows).unwrap();
    let index = f.index();
    f.build(&index, Family::Messenger);
    f.build(&index, Family::Artifact);
    let page = index
        .reader()
        .page(&Filter::default(), everything(), &paris(), false, 0, 9);
    let rows = rows::rows(conn, &page.unwrap().1).unwrap();
    let told = rows
        .iter()
        .flatten()
        .map(|r| (r.title.as_str(), r.elsewhere));
    assert_eq!(
        told.collect::<Vec<_>>(),
        // When it was read is the device's own.
        [
            ("received", true),
            ("sent", false),
            ("on a Mac", true),
            ("on a Mac", false)
        ]
    );
}

#[test]
fn each_date_is_an_event_and_a_doubtful_one_is_listed_apart() {
    let f = Fixture::new();
    let conn = f.case.connection();
    upsert_files(
        conn,
        f.source,
        None,
        &[
            file("ntfs:1", [Some("2026-01-02 03:04:05"); 3]),
            file("ntfs:2", [Some("1601-01-01 00:00:00"), None, None]),
            file("ntfs:3", [None, Some("2098-01-01 00:00:00"), None]),
            file("ntfs:4", [None, None, None]),
        ],
    )
    .unwrap();
    windows_artifacts::insert(
        conn,
        f.source,
        &[
            artifact(
                "prefetch",
                "CMD.EXE",
                serde_json::json!({
                    "last_run": "2026-01-02 03:04:05.1234567",
                    "previous_runs": ["2026-01-01 10:00:00", "2026-01-01 10:00:00", "2025-12-31 10:00:00"],
                }),
            ),
            // The UTC date is missing: its local twin stands for it.
            artifact(
                "browsers.history",
                "https://exemple.fr/",
                serde_json::json!({ "visit_time_local": "2026-02-01 12:00:00" }),
            ),
            // An expiry is not an event; a day is a day in every zone.
            artifact(
                "bits_jobs",
                "job",
                serde_json::json!({ "created": "2026-02-03", "expires": "2026-05-01 00:00:00" }),
            ),
        ],
    )
    .unwrap();
    let index = f.index();
    assert_eq!(f.state(&index, Family::File), Some(State::Missing));
    assert_eq!(f.build(&index, Family::File), 3);
    assert_eq!(f.build(&index, Family::Artifact), 5);
    assert_eq!(f.state(&index, Family::File), Some(State::Ready));
    assert_eq!(f.state(&index, Family::Artifact), Some(State::Ready));

    let part = build::coverage(conn, &index.built().unwrap())
        .unwrap()
        .remove(0);
    assert_eq!((part.events, part.odd, part.undated), (3, 2, 1));

    let mut reader = index.reader();
    let all = Filter::default();
    assert_eq!(
        reader.odd_counts(&all).unwrap(),
        [(Odd::Zero, 1), (Odd::Future, 1)]
    );
    assert_eq!(reader.odd(&all, Some(Odd::Zero), 0, 10).unwrap().len(), 1);
    let (n, events) = reader
        .page(&all, everything(), &paris(), false, 0, 100)
        .unwrap();
    assert_eq!(n, 8);
    let shown: Vec<_> = events
        .iter()
        .map(|e| (e.event_type.as_str(), text(e.utc), e.local, e.user.as_str()))
        .collect();
    assert_eq!(
        shown,
        [
            (
                "prefetch.previous_runs",
                "2025-12-31 10:00:00".into(),
                false,
                "ben"
            ),
            (
                "prefetch.previous_runs",
                "2026-01-01 10:00:00".into(),
                false,
                "ben"
            ),
            ("file.created", "2026-01-02 03:04:05".into(), false, "ana"),
            ("file.modified", "2026-01-02 03:04:05".into(), false, "ana"),
            ("file.accessed", "2026-01-02 03:04:05".into(), false, "ana"),
            (
                "prefetch.last_run",
                "2026-01-02 03:04:05".into(),
                false,
                "ben"
            ),
            (
                "browsers.history.visit_time",
                "2026-02-01 11:00:00".into(),
                true,
                "ben"
            ),
            (
                "bits_jobs.created",
                "2026-02-02 23:00:00".into(),
                true,
                "ben"
            ),
        ]
    );
    let rows = rows::rows(conn, &events).unwrap();
    let row = |i: usize| rows[i].as_ref().unwrap();
    assert_eq!(row(0).raw.as_deref(), Some("2025-12-31 10:00:00"));
    assert_eq!(row(5).raw.as_deref(), Some("2026-01-02 03:04:05.1234567"));
    assert_eq!(row(5).precision, Some(dates::Precision::Fraction(7)));
    assert_eq!(row(6).raw.as_deref(), Some("2026-02-01 12:00:00"));
    assert_eq!(row(7).precision, Some(dates::Precision::Day));
    let ids: std::collections::HashSet<_> = (0..8).map(|i| row(i).id.clone()).collect();
    assert_eq!(ids.len(), 8, "an identifier each");

    // Asked of the case for one element, its dates are those of the index.
    let now = at("2026-12-01 00:00:00");
    for e in &events {
        let dates = build::dates_of(conn, Family::of_type(&e.event_type), e.row, now).unwrap();
        assert!(
            dates.iter().any(|d| d.event_type == e.event_type
                && d.local == e.local
                && d.at.is_ok_and(|a| (a.ts, a.ns) == (e.ts, e.ns))),
            "{} of {}",
            e.event_type,
            e.row
        );
    }
    let file_id = |a: &str| -> i64 {
        conn.query_row("SELECT id FROM file_ref WHERE address = ?1", [a], |r| {
            r.get(0)
        })
        .unwrap()
    };
    let odd = build::dates_of(conn, Family::File, file_id("ntfs:2"), now).unwrap();
    assert_eq!((odd.len(), odd[0].at), (1, Err(Odd::Zero)));
    let none = build::dates_of(conn, Family::File, file_id("ntfs:4"), now).unwrap();
    assert!(none.is_empty());
    assert!(build::dates_of(conn, Family::Mail, 999, now)
        .unwrap()
        .is_empty());
}

#[test]
fn bars_pages_and_totals_agree_with_the_events_in_every_zone() {
    let f = Fixture::new();
    upsert_files(f.case.connection(), f.source, None, &many_files()).unwrap();
    let index = f.index();
    assert_eq!(f.build(&index, Family::File), 2_700);
    let mut reader = index.reader();
    let windows = [
        everything(),
        // Cutting slots at both ends.
        Window::new(at("2026-03-28 13:07:11"), at("2026-10-26 01:02:03")),
        Window::new(at("2026-03-29 00:59:59"), at("2026-03-29 01:00:01")),
        Window::new(at("2026-10-25 00:10:00"), at("2026-10-25 01:31:00")),
        Window::new(at("2026-06-01 08:00:00"), at("2026-06-01 08:00:01")),
        Window::new(at("2026-06-01 08:00:01"), at("2026-06-01 08:00:01")),
    ];
    let filters = [
        Filter::default(),
        Filter {
            types: Some(vec!["file.modified".into()]),
            ..Default::default()
        },
        Filter {
            sources: Some(vec![]),
            ..Default::default()
        },
        Filter {
            users: Some(vec![String::new()]),
            ..Default::default()
        },
    ];
    for name in ["Europe/Paris", "America/St_Johns", "UTC"] {
        let zone = &Zone::new(Some(name)).unwrap();
        for window in windows {
            for filter in &filters {
                // The whole list in one go is what the rest is held against.
                let (total, all) = reader.page(filter, window, zone, false, 0, 10_000).unwrap();
                assert_eq!(total, all.len() as u64);
                assert!(all.windows(2).all(|w| w[0].utc <= w[1].utc));
                assert!(all
                    .iter()
                    .all(|e| (window.start..window.end).contains(&e.utc)));

                // Pages end to end, both ways.
                for desc in [false, true] {
                    let mut paged: Vec<Event> = Vec::new();
                    for offset in (0..total + 7).step_by(311) {
                        let (_, rows) = reader
                            .page(filter, window, zone, desc, offset, 311)
                            .unwrap();
                        paged.extend(rows);
                    }
                    if desc {
                        paged.reverse();
                    }
                    assert_eq!(paged, all);
                }

                for unit in ["second10", "minute5", "hour", "day", "week", "month"] {
                    let Some(bounds) = zones::bounds(
                        zone,
                        zones::unit(unit).unwrap(),
                        window.start,
                        window.end.max(window.start + 1),
                    ) else {
                        continue;
                    };
                    let mut bars = vec![0u64; bounds.len() - 1];
                    for e in &all {
                        bars[bounds.partition_point(|b| *b <= e.utc) - 1] += 1;
                    }
                    for by in [By::Nothing, By::Category, By::Type, By::Source] {
                        let h = reader
                            .histogram(filter, window, zone, bounds.clone(), by)
                            .unwrap();
                        assert_eq!(h.total, total, "{name} {unit}");
                        let mut sums = vec![0u64; bars.len()];
                        for (_, counts) in &h.series {
                            counts.iter().zip(&mut sums).for_each(|(n, s)| *s += n);
                        }
                        assert_eq!(sums, bars, "{name} {unit} {by:?}");
                    }
                }
                let counted: u64 = reader
                    .counts(filter, window, zone)
                    .unwrap()
                    .iter()
                    .map(|c| c.n)
                    .sum();
                assert_eq!(counted, total);
            }
        }
        // Every event is found where the list has it.
        let all = Filter::default();
        let (total, events) = reader
            .page(&all, everything(), zone, false, 0, 10_000)
            .unwrap();
        for (i, e) in events.iter().enumerate().step_by(97) {
            let mut place = |desc| {
                reader
                    .position(&all, everything(), zone, desc, e)
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(place(false), i as u64);
            assert_eq!(place(true), total - 1 - i as u64);
        }
        let bounds = reader.bounds(&all, zone).unwrap().unwrap();
        assert_eq!(bounds.start, events[0].utc);
        assert_eq!(bounds.end, events[events.len() - 1].utc + 1);
        let outside = Window::new(bounds.start + 1, bounds.end);
        assert_eq!(
            reader
                .position(&all, outside, zone, false, &events[0])
                .unwrap(),
            None
        );
    }
}

#[test]
fn a_part_is_stale_once_the_case_changed_and_the_same_once_rebuilt() {
    let f = Fixture::new();
    let conn = f.case.connection();
    upsert_files(conn, f.source, None, &many_files()).unwrap();
    windows_artifacts::insert(
        conn,
        f.source,
        &[artifact(
            "bam",
            "a.exe",
            serde_json::json!({"last_execution": "2026-01-01 00:00:01"}),
        )],
    )
    .unwrap();
    let index = f.index();
    f.build(&index, Family::File);
    f.build(&index, Family::Artifact);
    let list = |index: &Index| {
        index
            .reader()
            .page(&Filter::default(), everything(), &paris(), false, 0, 10_000)
            .unwrap()
    };
    let before = list(&index);

    // One more file; another inventory; a treatment's rows replaced.
    upsert_files(conn, f.source, None, &[file("ntfs:x", [None; 3])]).unwrap();
    assert_eq!(f.state(&index, Family::File), Some(State::Stale));
    f.build(&index, Family::File);
    assert_eq!(f.state(&index, Family::File), Some(State::Ready));
    crate::case::file_refs::start_inventory(conn, f.source).unwrap();
    assert_eq!(f.state(&index, Family::File), Some(State::Stale));
    assert_eq!(f.state(&index, Family::Artifact), Some(State::Ready));
    windows_artifacts::replace_kinds(conn, f.source, &["bam"]).unwrap();
    assert_eq!(f.state(&index, Family::Artifact), Some(State::Stale));
    assert_eq!(f.build(&index, Family::Artifact), 0);
    f.build(&index, Family::File);

    let after = list(&index);
    assert_eq!(after.0, before.0 - 1);
    let files = |l: &(u64, Vec<Event>)| -> Vec<Event> {
        l.1.iter()
            .filter(|e| e.event_type != "bam.last_execution")
            .cloned()
            .collect()
    };
    assert_eq!(files(&after), files(&before));

    // The source leaves the case.
    let mut builder = Builder::new(&index).unwrap();
    builder.keep_only(&[f.source]).unwrap();
    assert_eq!(list(&index).0, after.0);
    builder.keep_only(&[]).unwrap();
    assert_eq!(list(&index).0, 0);
    // Nor its users, nor anything of it in the file's free pages.
    let conn = super::connect(&index.path).unwrap();
    for left in [
        "SELECT COUNT(*) FROM who",
        "SELECT * FROM pragma_freelist_count",
    ] {
        let n: i64 = conn.query_row(left, [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "{left}");
    }
}

#[test]
fn an_interrupted_build_keeps_what_the_index_had() {
    let f = Fixture::new();
    let conn = f.case.connection();
    upsert_files(conn, f.source, None, &many_files()).unwrap();
    let index = f.index();
    f.build(&index, Family::File);
    let revision = index.reader().revision().unwrap();
    {
        let mut builder = Builder::new(&index).unwrap();
        builder.begin(conn, f.source, Family::File).unwrap();
        builder.clear().unwrap();
        let mut cursor = Cursor::new(conn, f.source, Family::File).unwrap();
        let rows = build::read_chunk(conn, f.source, Family::File, &mut cursor, DAY).unwrap();
        builder.add(rows).unwrap();
        // Read while it is being written: the last revision, whole.
        let n = index
            .reader()
            .page(&Filter::default(), everything(), &paris(), false, 0, 1)
            .unwrap()
            .0;
        assert_eq!(n, 2_700);
    }
    let mut reader = index.reader();
    assert_eq!(reader.revision().unwrap(), revision);
    assert_eq!(
        reader
            .page(&Filter::default(), everything(), &paris(), false, 0, 1)
            .unwrap()
            .0,
        2_700
    );
    drop(reader);
    // The case says otherwise: it is to be built again.
    assert_eq!(f.state(&index, Family::File), Some(State::Stale));
}

#[test]
fn a_filtered_list_is_of_one_revision_while_the_index_is_brought_up_to_date() {
    let f = Fixture::new();
    upsert_files(f.case.connection(), f.source, None, &many_files()).unwrap();
    let index = f.index();
    f.build(&index, Family::File);
    let mut files = Refs::default();
    (1..=10).for_each(|id| files.insert(id));
    let rows = HashMap::from([(Family::File, files)]);
    assert!(index.reader().match_rows("f", &rows, &|| false).unwrap());
    let filter = Filter {
        matched: Some("f".into()),
        ..Default::default()
    };
    let count = |f: &Filter| {
        let mut reader = index.reader();
        let page = reader.page(f, everything(), &paris(), false, 0, 1);
        (page.unwrap().0, reader.revision_of(f).unwrap())
    };
    let before = count(&filter);
    assert!(before.0 > 0);
    Builder::new(&index).unwrap().keep_only(&[]).unwrap();
    assert_eq!(count(&filter), before);
    let all = count(&Filter::default());
    assert_eq!(all.0, 0);
    assert!(all.1 > before.1);
    // Asked with the reader in hand: what the index holds is read without it.
    let reader = index.reader();
    assert_eq!(index.built().unwrap().revision, all.1);
    assert!(reader.has_matched("f", true).unwrap());
    assert!(!reader.has_matched("f", false).unwrap());
}

#[test]
fn a_case_closed_without_saving_leaves_its_timeline_out_of_date() {
    let mut f = Fixture::new();
    upsert_files(f.case.connection(), f.source, None, &many_files()).unwrap();
    f.case.save().unwrap();
    let index = f.index();
    f.build(&index, Family::File);
    assert_eq!(f.state(&index, Family::File), Some(State::Ready));
    let path = f.case.path().to_path_buf();
    f.case.close(false).unwrap();
    let case = Case::open(&path).unwrap();
    let part = build::coverage(case.connection(), &index.built().unwrap())
        .unwrap()
        .into_iter()
        .find(|p| p.family == Family::File)
        .unwrap();
    assert_eq!(part.state, State::Stale);
}

#[test]
fn an_index_of_another_version_or_damaged_is_made_again() {
    let dir = tempfile::tempdir().unwrap();
    let case = dir.path().join("cas.sqlite");
    let path = file_of(&case);
    assert!(path.ends_with("cas.timeline"));
    assert!(!Index::exists(&case));
    drop(Index::open(&case).unwrap());
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("INSERT INTO who (name) VALUES ('x'); PRAGMA user_version = 99")
        .unwrap();
    drop(conn);
    let names = |index: &Index| -> i64 {
        index
            .reader()
            .conn
            .query_row("SELECT COUNT(*) FROM who", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(names(&Index::open(&case).unwrap()), 0);
    std::fs::write(&path, vec![0x5a; 40_000]).unwrap();
    assert_eq!(names(&Index::open(&case).unwrap()), 0);
}

#[test]
fn text_and_tags_give_the_rows_that_match() {
    let f = Fixture::new();
    let conn = f.case.connection();
    let ids = upsert_files(
        conn,
        f.source,
        None,
        &[
            file("ntfs:Été.txt", [Some("2026-01-01 00:00:01"), None, None]),
            file("ntfs:b.txt", [Some("2026-01-01 00:00:02"), None, None]),
        ],
    )
    .unwrap();
    windows_artifacts::insert(
        conn,
        f.source,
        &[
            artifact("bam", "x", serde_json::json!({"path": "C:\\Été\\x.exe", "last_execution": "2026-01-01 00:00:03"})),
            artifact("bam", "y", serde_json::json!({"path": "C:\\y.exe", "last_execution": "2026-01-01 00:00:04"})),
        ],
    )
    .unwrap();
    let index = f.index();
    f.build(&index, Family::File);
    f.build(&index, Family::Artifact);
    let count = |rows: &HashMap<Family, Refs>| {
        let mut reader = index.reader();
        assert!(reader.match_rows("f", rows, &|| false).unwrap());
        let filter = Filter {
            matched: Some("f".into()),
            ..Default::default()
        };
        assert!(reader
            .page(
                &Filter {
                    matched: Some("g".into()),
                    ..Default::default()
                },
                everything(),
                &paris(),
                false,
                0,
                1
            )
            .is_err());
        reader
            .page(&filter, everything(), &paris(), false, 0, 10)
            .unwrap()
            .1
            .iter()
            .map(|e| e.ts % 60)
            .collect::<Vec<_>>()
    };
    let search_or = |text: &str, kinds: &[&str], words: &[String]| {
        let kinds = kinds.iter().map(|k| k.to_string()).collect();
        let needle = filter::Needle::new(text).unwrap().or_words(kinds, words);
        let mut out: HashMap<Family, Refs> = HashMap::new();
        for family in Family::ALL {
            let mut cursor = Cursor::new(conn, f.source, family).unwrap();
            while !cursor.done() {
                let found = out.entry(family).or_default();
                filter::search_chunk(conn, f.source, family, &mut cursor, &needle, found).unwrap();
            }
        }
        out
    };
    let search = |text: &str| search_or(text, &[], &[]);
    assert_eq!(count(&search("ETE")), [1, 3]);
    assert_eq!(count(&search("C:\\y")), [4]);
    // A column's name is not its content.
    assert_eq!(count(&search("last_exec")), [0i64; 0]);
    assert!(filter::Needle::new("  ").is_none());
    // The words the interface translates: whole ones, where they are the application's.
    let word = |kind: &str, w: &str| count(&search_or("mot traduit", &[kind], &[w.into()]));
    assert_eq!(word("bam", "C:\\y.exe"), [4]);
    assert_eq!(word("bam", "y.exe"), [0i64; 0]);
    assert_eq!(word("shimcache", "C:\\y.exe"), [0i64; 0]);

    let tag = crate::case::tags::resolve_tag(conn, "vu", None).unwrap();
    conn.execute(
        "INSERT INTO file_tag (tag_id, file_id, tagged_on) VALUES (?1, ?2, 'x')",
        params![tag, ids[1]],
    )
    .unwrap();
    let artifact: i64 = conn
        .query_row(
            "SELECT id FROM windows_artifact WHERE title = 'x'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    crate::case::item_tags::tag_artifact(conn, artifact, tag).unwrap();
    let mut tagged = filter::tagged(conn, &[tag]).unwrap();
    assert_eq!(count(&tagged), [2, 3]);
    let found = search("ete");
    for (family, refs) in &mut tagged {
        refs.intersect(&found[family]);
    }
    assert_eq!(count(&tagged), [3]);
}

#[test]
fn a_chronology_is_saved_renamed_changed_and_taken_away() {
    let f = Fixture::new();
    let conn = f.case.connection();
    let b = views::create(conn, "Week-end", "{\"version\":1}").unwrap();
    let a = views::create(conn, "clé USB", "{}").unwrap();
    let names = |conn: &Connection| -> Vec<String> {
        let all = views::list(conn).unwrap();
        all.into_iter().map(|v| v.name).collect()
    };
    assert_eq!(names(conn), ["clé USB", "Week-end"]);
    let renamed = views::update(conn, b.id, Some("Avant"), None)
        .unwrap()
        .unwrap();
    assert_eq!(renamed.config, b.config);
    let changed = views::update(conn, b.id, None, Some("{}"))
        .unwrap()
        .unwrap();
    assert_eq!(
        (changed.name.as_str(), changed.config.as_str()),
        ("Avant", "{}")
    );
    views::delete(conn, a.id).unwrap();
    assert_eq!(names(conn), ["Avant"]);
    assert_eq!(views::update(conn, a.id, Some("x"), None).unwrap(), None);
}

#[test]
fn a_v70_case_gets_the_timelines_tables() {
    let mut f = Fixture::new();
    upsert_files(f.case.connection(), f.source, None, &many_files()).unwrap();
    f.case
        .connection()
        .execute_batch(
            "DROP TABLE timeline_source; DROP TABLE timeline_view; PRAGMA user_version = 70;",
        )
        .unwrap();
    f.case.save().unwrap();
    let path = f.case.path().to_path_buf();
    f.case.close(true).unwrap();
    f.case = Case::open(&path).unwrap();
    let index = f.index();
    assert_eq!(f.build(&index, Family::File), 2_700);
    assert_eq!(f.state(&index, Family::File), Some(State::Ready));
}

/// `FORENSICS_CASE_DB=<case>.sqlite`, a copy (it is migrated and written to):
/// the Timeline of a real case built whole, held against the case's own
/// counts, with how long each question takes.
#[test]
#[ignore = "real case, see its doc comment"]
fn real_timeline() {
    use std::time::Instant;
    let Ok(path) = std::env::var("FORENSICS_CASE_DB") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    let started = Instant::now();
    let case = Case::open(&path).unwrap();
    let conn = case.connection();
    println!("ouverture {:.1?}", started.elapsed());
    let _ = remove(&file_of(&path));
    let index = Index::open(&path).unwrap();
    let now = crate::dates::now_secs();
    let started = Instant::now();
    let parts = build::coverage(conn, &index.built().unwrap()).unwrap();
    println!("couverture {:.1?}", started.elapsed());

    let started = Instant::now();
    let mut held = std::time::Duration::ZERO;
    let mut builder = Builder::new(&index).unwrap();
    for part in &parts {
        let from = Instant::now();
        builder.begin(conn, part.source, part.family).unwrap();
        builder.clear().unwrap();
        let mut cursor = Cursor::new(conn, part.source, part.family).unwrap();
        while !cursor.done() {
            let chunk = Instant::now();
            let rows = build::read_chunk(conn, part.source, part.family, &mut cursor, now).unwrap();
            held = held.max(chunk.elapsed());
            builder.add(rows).unwrap();
        }
        let n = builder.finish().unwrap();
        println!(
            "  source {} {}: {} lignes, {n} événements, {:.1?}",
            part.source,
            part.family.as_str(),
            part.rows,
            from.elapsed()
        );
    }
    builder.close();
    println!(
        "construction {:.1?}, verrou du cas tenu au plus {held:.1?}, index {} Mo",
        started.elapsed(),
        index.size() / 1_000_000
    );

    // The heaviest part once more: what bringing it up to date costs.
    if let Some(part) = parts.iter().max_by_key(|p| p.rows) {
        let started = Instant::now();
        let mut builder = Builder::new(&index).unwrap();
        builder.begin(conn, part.source, part.family).unwrap();
        builder.clear().unwrap();
        let cleared = started.elapsed();
        let mut cursor = Cursor::new(conn, part.source, part.family).unwrap();
        while !cursor.done() {
            let rows = build::read_chunk(conn, part.source, part.family, &mut cursor, now).unwrap();
            builder.add(rows).unwrap();
        }
        builder.finish().unwrap();
        builder.close();
        println!(
            "partie la plus lourde refaite : effacée {cleared:.1?}, en tout {:.1?}, index {} Mo",
            started.elapsed(),
            index.size() / 1_000_000
        );
    }

    // Against the case: each date column counted by SQL alone.
    let counted: HashMap<String, u64> = {
        let reader = index.reader();
        let mut out: HashMap<String, u64> = HashMap::new();
        for table in ["slot", "odd"] {
            let n = if table == "slot" {
                "SUM(n)"
            } else {
                "COUNT(*)"
            };
            let sql = format!(
                "SELECT e.name, {n} FROM {table} t JOIN etype e ON e.id = t.type GROUP BY 1"
            );
            let mut stmt = reader.conn.prepare(&sql).unwrap();
            let rows = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
                })
                .unwrap();
            for row in rows {
                let (name, n) = row.unwrap();
                *out.entry(name).or_default() += n;
            }
        }
        out
    };
    let live = "source_id IN (SELECT id FROM source WHERE deleted_on IS NULL)";
    let (c, m, a): (i64, i64, i64) = conn
        .query_row(
            &format!(
                "SELECT COUNT(created_s), COUNT(modified_s), COUNT(accessed_s) FROM file_ref
                 WHERE deleted_on IS NULL AND is_virtual = 0 AND {live}"
            ),
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let of = |name: &str| counted.get(name).copied().unwrap_or(0) as i64;
    assert_eq!(
        (of("file.created"), of("file.modified"), of("file.accessed")),
        (c, m, a)
    );
    let kinds: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT DISTINCT kind FROM artifact_count WHERE live > 0")
            .unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    };
    let mut differ = 0;
    for kind in kinds.iter().filter(|k| catalog::has_events(k)) {
        for column in catalog::columns(kind).iter().filter(|c| !c.list) {
            let date = |c: &str| format!("NULLIF(json_extract(data, '$.\"{c}\"'), '')");
            let n: i64 = conn
                .query_row(
                    &format!(
                        "SELECT COUNT(COALESCE({}, {})) FROM windows_artifact
                         WHERE kind = ?1 AND deleted_on IS NULL AND {live}",
                        date(column.column),
                        date(column.twin.unwrap_or(column.column))
                    ),
                    [kind],
                    |r| r.get(0),
                )
                .unwrap();
            let name = format!("{kind}.{}", column.column);
            if of(&name) != n {
                differ += 1;
                println!("  ÉCART {name}: index {}, cas {n}", of(&name));
            }
        }
    }
    assert_eq!(differ, 0);

    let mut reader = index.reader();
    let zone = &paris();
    let all = Filter::default();
    let started = Instant::now();
    let window = reader.bounds(&all, zone).unwrap().unwrap();
    println!(
        "période {} -> {} {:.1?}",
        text(window.start),
        text(window.end),
        started.elapsed()
    );
    let unit = zones::auto(window.start, window.end, 250);
    let bars = |w: Window| {
        zones::bounds(
            zone,
            zones::unit(zones::auto(w.start, w.end, 250)).unwrap(),
            w.start,
            w.end,
        )
        .unwrap()
    };
    for by in [By::Nothing, By::Category, By::Source] {
        let started = Instant::now();
        let h = reader
            .histogram(&all, window, zone, bars(window), by)
            .unwrap();
        println!(
            "graphique {by:?} par {unit}: {} {:.1?}",
            h.total,
            started.elapsed()
        );
        if by == By::Category {
            for (name, bars) in &h.series {
                println!("    {name}: {}", bars.iter().sum::<u64>());
            }
        }
    }
    let started = Instant::now();
    let counts = reader.counts(&all, window, zone).unwrap();
    println!("compteurs: {} {:.1?}", counts.len(), started.elapsed());
    let started = Instant::now();
    let (total, first) = reader.page(&all, window, zone, false, 0, 200).unwrap();
    println!("première page sur {total} {:.1?}", started.elapsed());
    let mut worst = std::time::Duration::ZERO;
    let mut shown = 0;
    for i in 0..40 {
        let started = Instant::now();
        let (_, events) = reader
            .page(&all, window, zone, i % 2 == 0, total / 41 * (i + 1), 200)
            .unwrap();
        worst = worst.max(started.elapsed());
        shown += rows::rows(conn, &events).unwrap().iter().flatten().count();
    }
    println!("40 pages au hasard: au pire {worst:.1?}, {shown} lignes trouvées dans le cas");
    let middle = &first[first.len() / 2];
    let started = Instant::now();
    let place = reader.position(&all, window, zone, false, middle).unwrap();
    assert_eq!(place, Some(first.len() as u64 / 2));
    println!("position {:.1?}", started.elapsed());
    let week = Window::new(window.end - 400 * DAY, window.end - 394 * DAY);
    let started = Instant::now();
    let h = reader
        .histogram(
            &all,
            week,
            zone,
            zones::bounds(zone, zones::Unit::Seconds(300), week.start, week.end).unwrap(),
            By::Category,
        )
        .unwrap();
    println!("six jours par 5 min: {} {:.1?}", h.total, started.elapsed());
    println!("à vérifier {:?}", reader.odd_counts(&all).unwrap());

    let started = Instant::now();
    let needle = filter::Needle::new("setup").unwrap();
    let mut found: HashMap<Family, Refs> = HashMap::new();
    let mut held = std::time::Duration::ZERO;
    for part in &parts {
        let mut cursor = Cursor::new(conn, part.source, part.family).unwrap();
        while !cursor.done() {
            let chunk = Instant::now();
            let refs = found.entry(part.family).or_default();
            filter::search_chunk(conn, part.source, part.family, &mut cursor, &needle, refs)
                .unwrap();
            held = held.max(chunk.elapsed());
        }
    }
    println!(
        "texte cherché {:.1?} (verrou {held:.1?})",
        started.elapsed()
    );
    let started = Instant::now();
    assert!(reader.match_rows("setup", &found, &|| false).unwrap());
    let filter = Filter {
        matched: Some("setup".into()),
        ..Default::default()
    };
    let h = reader
        .histogram(&filter, window, zone, bars(window), By::Nothing)
        .unwrap();
    println!("filtré: {} {:.1?}", h.total, started.elapsed());
    drop(reader);
    case.close(false).unwrap();
}

/// `FORENSICS_TIMELINE_EVENTS=10000000 cargo test -p forensics-core --lib load_timeline -- --ignored --nocapture`:
/// an invented case of that many events (a million by default) -- ten years of
/// them, a quarter in one week, a tenth at one same second, half on a local
/// clock --, and how long each question takes.
#[test]
#[ignore = "load, see its doc comment"]
fn load_timeline() {
    use std::time::{Duration, Instant};
    let wanted: i64 = std::env::var("FORENSICS_TIMELINE_EVENTS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(1_000_000);
    let f = Fixture::new();
    let conn = f.case.connection();
    let (from, week) = (at("2016-01-01 00:00:00"), at("2024-03-04 00:00:00"));
    conn.execute(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?2),
           at(i, r) AS (SELECT i, abs(random()) FROM n)
         INSERT INTO file_ref (source_id, address, path, name_len, created_s, modified_s, accessed_s, time_basis)
         SELECT ?1, 'ntfs:' || i, '/Users/ana/dossier' || (i % 5000) || '/f' || i, 1 + length(i),
           CASE WHEN r % 100 < 65 THEN ?3 + r % 315360000 WHEN r % 100 < 90 THEN ?4 + r % 604800 ELSE ?4 END,
           CASE WHEN r % 7 < 5 THEN ?3 + (r / 7) % 315360000 ELSE ?4 + (r / 7) % 604800 END,
           ?3 + (r / 11) % 315360000,
           CASE i % 2 WHEN 0 THEN 'utc' ELSE 'local' END
         FROM at",
        params![f.source, wanted / 3, from, week],
    )
    .unwrap();
    // Resident memory now, in MB (`ps`: none elsewhere than on Unix).
    let memory = || {
        let pid = std::process::id().to_string();
        let ps = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output();
        let kb = ps
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok()?.trim().parse::<u64>().ok());
        kb.unwrap_or(0) / 1_024
    };
    println!("cas inventé écrit, mémoire {} Mo", memory());
    let index = f.index();
    let started = Instant::now();
    let built = f.build(&index, Family::File);
    println!(
        "{built} événements : index construit en {:.1?}, {} Mo, mémoire {} Mo",
        started.elapsed(),
        index.size() / 1_000_000,
        memory()
    );
    assert_eq!(built, (wanted / 3 * 3) as u64);

    let zone = &paris();
    let all = Filter::default();
    let mut reader = index.reader();
    let whole = reader.bounds(&all, zone).unwrap().unwrap();
    // Forty windows, from the whole to about an hour, here and there.
    let windows: Vec<Window> = (0..40i64)
        .map(|i| {
            let span = ((whole.end - whole.start) >> (i % 17)).max(3_600);
            let start = whole.start + (whole.end - whole.start - span) / 40 * i;
            Window::new(start, start + span)
        })
        .collect();
    let say = |what: &str, mut times: Vec<Duration>| {
        times.sort();
        let at = |p: usize| times[(times.len() * p / 100).min(times.len() - 1)];
        println!(
            "{what}: p50 {:.1?}, p95 {:.1?}, au pire {:.1?}",
            at(50),
            at(95),
            at(100)
        );
    };
    for by in [By::Nothing, By::Category] {
        let times = windows.iter().map(|w| {
            let started = Instant::now();
            let unit = zones::unit(zones::auto(w.start, w.end, 250)).unwrap();
            let bars = zones::bounds(zone, unit, w.start, w.end).unwrap();
            reader.histogram(&all, *w, zone, bars, by).unwrap();
            started.elapsed()
        });
        say(&format!("graphique {by:?}"), times.collect());
    }
    let started = Instant::now();
    let unit = zones::unit("month").unwrap();
    let bars = zones::bounds(zone, unit, whole.start, whole.end).unwrap();
    let h = reader
        .histogram(&all, whole, zone, bars, By::Nothing)
        .unwrap();
    println!("toute la période par mois: {:.1?}", started.elapsed());
    assert_eq!(h.total, built);
    let times = windows.iter().map(|w| {
        let started = Instant::now();
        reader.counts(&all, *w, zone).unwrap();
        started.elapsed()
    });
    say("compteurs", times.collect());
    let times = windows.iter().map(|w| {
        let started = Instant::now();
        let (_, events) = reader.page(&all, *w, zone, false, 0, 200).unwrap();
        rows::rows(conn, &events).unwrap();
        started.elapsed()
    });
    say("première page d'une période", times.collect());
    let times = (0..40).map(|i| {
        let started = Instant::now();
        let at = built / 41 * (i + 1);
        let (_, events) = reader.page(&all, whole, zone, i % 2 == 0, at, 200).unwrap();
        rows::rows(conn, &events).unwrap();
        started.elapsed()
    });
    say("page n'importe où", times.collect());
    // What an export reads: pages of a thousand, one after the other.
    let started = Instant::now();
    let pages = 100;
    for i in 0..pages {
        let (_, events) = reader
            .page(&all, whole, zone, false, built / 2 + i * 1_000, 1_000)
            .unwrap();
        rows::rows(conn, &events).unwrap();
    }
    println!(
        "lecture pour l'export: {:.0} événements par seconde",
        (pages * 1_000) as f64 / started.elapsed().as_secs_f64()
    );
    println!("mémoire à la fin {} Mo", memory());
}
