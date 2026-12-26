use super::*;
use crate::datasource::memory::BytesSource;
use crate::registry::testing::{utf16z, Bins};

/// 2023-11-14 22:13:20 UTC as a FILETIME.
const FILETIME: u64 = (1_700_000_000 + 11_644_473_600) * 10_000_000;

fn hive() -> Hive {
    let mut b = Bins::new();
    let guid: Vec<u8> = vec![
        0xc4, 0x10, 0xd9, 0x9c, 0x18, 0x60, 0x02, 0x4f, 0x8b, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff,
        0xee,
    ];
    let deep = b.key(
        "Deep",
        &[],
        &[("Name", 1, utf16z("héllo wörld"))],
        1_700_000_000,
    );
    let run = b.key(
        "Run",
        &[deep],
        &[
            ("", 4, 7u32.to_le_bytes().to_vec()),
            ("Zeta", 1, utf16z("last")),
            ("alpha", 7, {
                // "one\0two\0\0": a list ends with an empty string.
                let mut m = utf16z("one");
                m.extend(utf16z("two"));
                m.extend([0, 0]);
                m
            }),
            ("When", 3, FILETIME.to_le_bytes().to_vec()),
            ("Epoch", 4, 1_700_000_000u32.to_le_bytes().to_vec()),
            ("Id", 3, guid),
            ("Qword", 11, FILETIME.to_le_bytes().to_vec()),
            (
                "Text",
                3,
                "C:\\Windows"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect(),
            ),
            ("Big", 3, vec![0xAB; 70_000]),
        ],
        1_700_000_100,
    );
    let software = b.nk("Software", &[run], &[], 1_700_000_200);
    let other = b.nk("other", &[], &[], 1_700_000_300);
    let root = b.nk("ROOT", &[software, other], &[], 1_700_000_400);
    Hive::open(&BytesSource::new(b.file(root, false))).unwrap()
}

#[test]
fn a_key_lists_its_subkeys_and_values_by_name() {
    let h = hive();
    let root = list_key(&h, "").unwrap();
    assert_eq!(root.key.name, "ROOT");
    assert_eq!(root.key.path, "");
    // Name order without regard to case, each with its own path.
    let names: Vec<(&str, &str)> = root
        .subkeys
        .iter()
        .map(|k| (k.name.as_str(), k.path.as_str()))
        .collect();
    assert_eq!(names, [("other", "other"), ("Software", "Software")]);
    // The path given in any case comes back as the keys spell it.
    let run = list_key(&h, "software\\RUN").unwrap();
    assert_eq!(run.key.path, "Software\\Run");
    assert_eq!(run.key.last_written.as_deref(), Some("2023-11-14 22:15:00"));
    assert_eq!(run.key.subkey_count, 1);
    assert_eq!(run.subkeys[0].path, "Software\\Run\\Deep");
    // The default value first, then by name without regard to case.
    let values: Vec<&str> = run.values.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(
        values,
        ["", "alpha", "Big", "Epoch", "Id", "Qword", "Text", "When", "Zeta"]
    );
    assert_eq!(
        (run.values[0].kind.as_str(), run.values[0].preview.as_str()),
        ("REG_DWORD", "7")
    );
    assert_eq!(run.values[1].preview, "one ; two");
    // A binary value's text is abridged, its size is whole.
    let big = &run.values[2];
    assert_eq!((big.kind.as_str(), big.size), ("REG_BINARY", 70_000));
    assert!(big.preview.ends_with(" bytes)") || big.preview.contains('…'));
    assert!(list_key(&h, "Software\\Nowhere").is_none());
    assert_eq!((run.more_subkeys, run.more_values), (0, 0));
}

#[test]
fn a_value_gives_its_bytes_and_what_they_read_as() {
    let h = hive();
    let detail = |name: &str| value_detail(&h, "Software\\Run", name).unwrap();
    let get = |d: &ValueDetail, label: &str| {
        d.readings
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, v)| v.clone())
    };
    let when = detail("When");
    assert_eq!(when.size, 8);
    assert_eq!(when.hex.len(), 16);
    assert_eq!(
        get(&when, "as a FILETIME (UTC)").as_deref(),
        Some("2023-11-14 22:13:20")
    );
    let epoch = detail("Epoch");
    assert_eq!(get(&epoch, "decimal").as_deref(), Some("1700000000"));
    assert_eq!(
        get(&epoch, "as a Unix time (UTC)").as_deref(),
        Some("2023-11-14 22:13:20")
    );
    let q = detail("Qword");
    assert_eq!(
        get(&q, "as a FILETIME (UTC)").as_deref(),
        Some("2023-11-14 22:13:20")
    );
    assert_eq!(
        get(&detail("Id"), "as a GUID").as_deref(),
        Some("{9cd910c4-6018-4f02-8b44-33221100ffee}")
    );
    assert_eq!(
        get(&detail("Text"), "UTF-16 text").as_deref(),
        Some("C:\\Windows")
    );
    assert_eq!(
        get(&detail("alpha"), "strings").as_deref(),
        Some("one\ntwo")
    );
    // The default value is asked for by the empty name; names ignore case.
    assert_eq!(detail("").kind, "REG_DWORD");
    assert_eq!(detail("ZETA").name, "Zeta");
    // A long value is cut, and says so.
    let big = detail("Big");
    assert!(big.truncated);
    assert_eq!((big.size, big.hex.len()), (70_000, 2 * 64 * 1024));
    assert!(!when.truncated);
    assert!(value_detail(&h, "Software\\Run", "nothing").is_none());
    assert!(value_detail(&h, "Nowhere", "x").is_none());
}

#[test]
fn a_search_finds_keys_values_and_data_below_a_key() {
    let h = hive();
    let all = FindWhat {
        keys: true,
        values: true,
        data: true,
    };
    let hits =
        |from: &str, needle: &str, what: FindWhat| -> Vec<(String, Option<String>, &'static str)> {
            find(&h, from, needle, what)
                .hits
                .into_iter()
                .map(|h| (h.path, h.value, h.matched))
                .collect()
        };
    // Key names, depth first in name order, any case.
    assert_eq!(
        hits("", "DEEP", all),
        [("Software\\Run\\Deep".to_string(), None, "key")]
    );
    // A value's name, and the text in data (a string, UTF-16 in a binary).
    assert_eq!(
        hits("", "zeta", all),
        [(
            "Software\\Run".to_string(),
            Some("Zeta".to_string()),
            "value"
        )]
    );
    assert_eq!(
        hits("", "wörld", all),
        [(
            "Software\\Run\\Deep".to_string(),
            Some("Name".to_string()),
            "data"
        )]
    );
    assert_eq!(
        hits("", "c:\\windows", all),
        [(
            "Software\\Run".to_string(),
            Some("Text".to_string()),
            "data"
        )]
    );
    // Only what is asked for.
    let keys_only = FindWhat {
        keys: true,
        values: false,
        data: false,
    };
    assert!(hits("", "zeta", keys_only).is_empty());
    let data_only = FindWhat {
        keys: false,
        values: false,
        data: true,
    };
    assert!(hits("", "zeta", data_only).is_empty());
    assert_eq!(hits("", "last", data_only).len(), 1);
    // From a key down: nothing above it.
    assert!(hits("Software\\Run\\Deep", "run", all).is_empty());
    assert!(!hits("Software", "run", all).is_empty());
    // A number is found by its decimal or hexadecimal text.
    assert_eq!(hits("", "1700000000", data_only).len(), 1);
    // Nothing to look for, or nowhere to look.
    assert!(hits("", "", all).is_empty());
    assert!(hits("Nowhere", "x", all).is_empty());
    assert!(!find(&h, "", "deep", all).partial);
}

#[test]
fn the_viewer_describes_the_hive_and_declines_what_is_not_one() {
    let mut b = Bins::new();
    let root = b.nk("ROOT", &[], &[], 1_700_000_400);
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(b.file(root, true)));
    assert!(RegistryViewer.accepts(b"regf....", "NTUSER.DAT"));
    let out = RegistryViewer
        .render(&src, "x", &ViewOptions::default())
        .unwrap()
        .unwrap();
    match out.content.unwrap() {
        ViewerContent::Registry {
            hive_name,
            dirty,
            version,
            root,
            ..
        } => {
            assert_eq!(hive_name, "\\SystemRoot\\x\\NTUSER.DAT");
            assert!(dirty);
            assert_eq!(version, "1.5");
            assert_eq!((root.name.as_str(), root.path.as_str()), ("ROOT", ""));
        }
        other => panic!("{other:?}"),
    }
    let junk: Arc<dyn DataSource> = Arc::new(BytesSource::new(b"regf junk".to_vec()));
    assert!(RegistryViewer
        .render(&junk, "x", &ViewOptions::default())
        .unwrap()
        .is_none());
}

/// The transaction logs beside a hive are asked for by their names; logs that
/// do not continue the hive change nothing and do not break the view.
#[test]
fn the_logs_beside_a_dirty_hive_are_looked_up() {
    use std::sync::Mutex;
    let mut b = Bins::new();
    let root = b.nk("ROOT", &[], &[], 1_700_000_400);
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(b.file(root, true)));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let siblings = crate::viewer::Siblings::new(move |name| {
        log.lock().unwrap().push(name.to_string());
        Some(Arc::new(BytesSource::new(vec![0; 4096])) as Arc<dyn DataSource>)
    });
    let options = ViewOptions {
        siblings,
        ..ViewOptions::default()
    };
    let out = RegistryViewer
        .render(&src, "NTUSER.DAT", &options)
        .unwrap()
        .unwrap();
    assert_eq!(
        *asked.lock().unwrap(),
        ["NTUSER.DAT.LOG1", "NTUSER.DAT.LOG2", "NTUSER.DAT.LOG"]
    );
    match out.content.unwrap() {
        ViewerContent::Registry {
            dirty,
            logs_applied,
            ..
        } => assert!(dirty && logs_applied == 0),
        other => panic!("{other:?}"),
    }
}

/// A damaged hive never panics a listing or a search.
#[test]
fn damaged_hives_never_panic() {
    let mut b = Bins::new();
    let v = b.key("K", &[], &[("a", 1, utf16z("x")), ("b", 3, vec![1; 40])], 1);
    let root = b.nk("ROOT", &[v], &[], 2);
    let good = b.file(root, false);
    let mut seed = 0x9e37_79b9u32;
    let all = FindWhat {
        keys: true,
        values: true,
        data: true,
    };
    for round in 0..300 {
        let mut bytes = good.clone();
        for _ in 0..(round % 6 + 1) {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = 4096 + (seed >> 8) as usize % (bytes.len() - 4096);
            bytes[at] ^= (seed >> 24) as u8 | 1;
        }
        if round % 5 == 0 {
            bytes.truncate(4096 + (round * 37) % (bytes.len() - 4096));
        }
        let Ok(h) = Hive::open(&BytesSource::new(bytes)) else {
            continue;
        };
        let _ = root_info(&h);
        let _ = list_key(&h, "");
        let _ = list_key(&h, "K");
        let _ = value_detail(&h, "K", "b");
        let _ = find(&h, "", "x", all);
    }
}

/// `FORENSICS_HIVE=<hive>` `FORENSICS_FIND=<text>`: how long a real hive takes
/// to open, list and search (printed with `--nocapture`).
#[test]
#[ignore]
fn real_hive_timings() {
    let Ok(path) = std::env::var("FORENSICS_HIVE") else {
        return;
    };
    let t = Instant::now();
    let h = Hive::open(
        &crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    )
    .unwrap();
    println!("open: {:?}, dirty {}", t.elapsed(), h.dirty);
    let t = Instant::now();
    let root = list_key(&h, "").unwrap();
    println!("root: {} subkeys, {:?}", root.subkeys.len(), t.elapsed());
    // The biggest key among the root's children, and what it costs to list.
    let mut biggest: Option<(String, u32)> = None;
    for k in &root.subkeys {
        if biggest.as_ref().is_none_or(|b| k.subkey_count > b.1) {
            biggest = Some((k.path.clone(), k.subkey_count));
        }
    }
    if let Some((path, count)) = biggest {
        let t = Instant::now();
        let l = list_key(&h, &path).unwrap();
        println!(
            "{path}: {count} subkeys, listed {} in {:?}",
            l.subkeys.len(),
            t.elapsed()
        );
        if let Some(deep) = l.subkeys.iter().max_by_key(|k| k.subkey_count) {
            let t = Instant::now();
            let d = list_key(&h, &deep.path).unwrap();
            println!(
                "{}: {} subkeys, {} values in {:?}",
                deep.path,
                d.subkeys.len(),
                d.values.len(),
                t.elapsed()
            );
        }
    }
    if let Ok(needle) = std::env::var("FORENSICS_FIND") {
        let t = Instant::now();
        let r = find(
            &h,
            "",
            &needle,
            FindWhat {
                keys: true,
                values: true,
                data: true,
            },
        );
        println!(
            "find {needle:?}: {} hits, visited {}, partial {}, {:?}",
            r.hits.len(),
            r.visited,
            r.partial,
            t.elapsed()
        );
        for hit in r.hits.iter().take(5) {
            println!("  {:?}", hit);
        }
    }
}
