use std::sync::Arc;

use plist::{Dictionary, Uid, Value};

use super::*;
use crate::datasource::memory::BytesSource;

fn render(bytes: Vec<u8>) -> Option<(String, bool, Node)> {
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
    let out = PlistViewer
        .render(&source, "x.plist", &ViewOptions::default())
        .unwrap()?;
    match out.content? {
        ViewerContent::Plist {
            format,
            archived,
            root,
            ..
        } => Some((format.to_string(), archived, root)),
        _ => None,
    }
}

fn dict(entries: Vec<(&str, Value)>) -> Value {
    let mut d = Dictionary::new();
    for (k, v) in entries {
        d.insert(k.into(), v);
    }
    Value::Dictionary(d)
}

fn binary(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    v.to_writer_binary(&mut out).unwrap();
    out
}

fn entry<'a>(n: &'a Node, key: &str) -> &'a Node {
    match n {
        Node::Dict { entries, .. } => &entries.iter().find(|(k, _)| k == key).unwrap().1,
        other => panic!("not a dictionary: {other:?}"),
    }
}

#[test]
fn an_xml_and_a_binary_plist_give_the_same_tree() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>name</key><string>Livebox</string><key>count</key><integer>3</integer>
<key>when</key><date>2023-11-14T22:13:20Z</date><key>ok</key><true/>
<key>list</key><array><string>a</string><real>1.5</real></array></dict></plist>"#
        .to_vec();
    let (format, archived, root) = render(xml.clone()).unwrap();
    assert_eq!((format.as_str(), archived), ("xml", false));
    assert!(matches!(entry(&root, "name"), Node::Str { v, .. } if v == "Livebox"));
    assert!(matches!(entry(&root, "count"), Node::Int { v, .. } if v == "3"));
    assert!(matches!(entry(&root, "when"), Node::Date { v } if v == "2023-11-14 22:13:20 UTC"));
    assert!(matches!(entry(&root, "ok"), Node::Bool { v: true }));
    let Node::Array { items, .. } = entry(&root, "list") else {
        panic!()
    };
    assert_eq!(items.len(), 2);
    let value = Value::from_reader(std::io::Cursor::new(&xml)).unwrap();
    let (format, _, again) = render(binary(&value)).unwrap();
    assert_eq!(format, "binary");
    assert_eq!(again, root);
}

/// Apple's "no date", the year 1: a panic on Windows (whose `SystemTime` stops at 1601) when the
/// plist crate kept dates as one, and a binary plist holding it unreadable there.
#[test]
fn a_date_of_the_year_one_is_read_and_shown_everywhere() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>none</key><date>0001-01-01T00:00:00Z</date>
<key>far</key><date>9999-12-31T23:59:59Z</date></dict></plist>"#
        .to_vec();
    let (_, _, root) = render(xml.clone()).unwrap();
    assert!(matches!(entry(&root, "none"), Node::Date { v } if v == "0001-01-01 00:00:00 UTC"));
    assert!(matches!(entry(&root, "far"), Node::Date { v } if v == "9999-12-31 23:59:59 UTC"));
    let value = Value::from_reader(std::io::Cursor::new(&xml)).unwrap();
    let (format, _, again) = render(binary(&value)).unwrap();
    assert_eq!(format, "binary");
    assert_eq!(again, root);
}

#[test]
fn a_number_named_as_a_time_says_what_time() {
    let v = dict(vec![
        ("LastConnected", Value::Real(628_000_000.5)),
        ("CreationTime", Value::Integer(1_700_000_000.into())),
        ("count", Value::Integer(1_700_000_000.into())),
        ("lastLoginPanic", Value::Real(721_692_800.064)),
    ]);
    let (_, _, root) = render(binary(&v)).unwrap();
    let note = |k: &str| match entry(&root, k) {
        Node::Real { note, .. } | Node::Int { note, .. } => note.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        note("LastConnected").as_deref(),
        Some("Apple time: 2020-11-25 12:26:40 UTC")
    );
    assert_eq!(
        note("CreationTime").as_deref(),
        Some("Unix time: 2023-11-14 22:13:20 UTC")
    );
    // A number no name says is a time stays a number (unless an Apple real).
    assert_eq!(note("count"), None);
    assert!(note("lastLoginPanic")
        .unwrap()
        .starts_with("Apple time: 2023-11-14"));
}

#[test]
fn data_that_is_a_plist_text_or_an_image_is_opened_or_named() {
    let inner = binary(&dict(vec![("secret", Value::String("hello".into()))]));
    let v = dict(vec![
        ("blob", Value::Data(inner)),
        ("text", Value::Data(b"just text".to_vec())),
        ("png", Value::Data(b"\x89PNG\r\n\x1a\n\0\0".to_vec())),
        ("bytes", Value::Data(vec![0, 1, 2, 255])),
    ]);
    let (_, _, root) = render(binary(&v)).unwrap();
    let Node::Data { what, decoded, .. } = entry(&root, "blob") else {
        panic!()
    };
    assert_eq!(what.as_deref(), Some("property list"));
    assert!(
        matches!(entry(decoded.as_ref().unwrap(), "secret"), Node::Str { v, .. } if v == "hello")
    );
    assert!(matches!(entry(&root, "text"), Node::Data { text: Some(t), .. } if t == "just text"));
    assert!(matches!(entry(&root, "png"), Node::Data { what: Some(w), .. } if w == "PNG image"));
    assert!(
        matches!(entry(&root, "bytes"), Node::Data { len: 4, hex, text: None, what: None, .. } if hex == "00 01 02 ff")
    );
}

/// An `NSKeyedArchiver` archive of `{"name": "Lucas", "list": [1, "x"]}`.
fn archive() -> Value {
    let class = |name: &str| {
        dict(vec![
            ("$classname", Value::String(name.into())),
            ("$classes", Value::Array(vec![])),
        ])
    };
    let uid = |n: u64| Value::Uid(Uid::new(n));
    let objects = vec![
        Value::String("$null".into()),
        // 1: the dictionary
        dict(vec![
            ("$class", uid(2)),
            ("NS.keys", Value::Array(vec![uid(4), uid(5)])),
            ("NS.objects", Value::Array(vec![uid(6), uid(7)])),
        ]),
        class("NSDictionary"),
        class("NSArray"),
        Value::String("name".into()),
        Value::String("list".into()),
        Value::String("Lucas".into()),
        // 7: the array
        dict(vec![
            ("$class", uid(3)),
            (
                "NS.objects",
                Value::Array(vec![Value::Integer(1.into()).clone(), uid(8)]),
            ),
        ]),
        Value::String("x".into()),
    ];
    dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$objects", Value::Array(objects)),
        ("$top", dict(vec![("root", uid(1))])),
        ("$version", Value::Integer(100_000.into())),
    ])
}

#[test]
fn an_archive_is_laid_out_as_the_objects_it_archives() {
    let (_, archived, root) = render(binary(&archive())).unwrap();
    assert!(archived);
    let Node::Dict { class, .. } = &root else {
        panic!("{root:?}")
    };
    assert_eq!(class.as_deref(), Some("NSDictionary"));
    assert!(matches!(entry(&root, "name"), Node::Str { v, .. } if v == "Lucas"));
    let Node::Array { items, class } = entry(&root, "list") else {
        panic!()
    };
    assert_eq!(class.as_deref(), Some("NSArray"));
    assert!(matches!(&items[0], Node::Int { v, .. } if v == "1"));
    assert!(matches!(&items[1], Node::Str { v, .. } if v == "x"));
    // An archive inside data is opened too.
    let (_, _, outer) = render(binary(&dict(vec![(
        "blob",
        Value::Data(binary(&archive())),
    )])))
    .unwrap();
    let Node::Data { what, decoded, .. } = entry(&outer, "blob") else {
        panic!()
    };
    assert_eq!(what.as_deref(), Some("NSKeyedArchiver archive"));
    assert!(
        matches!(entry(decoded.as_ref().unwrap(), "name"), Node::Str { v, .. } if v == "Lucas")
    );
}

#[test]
fn an_archive_that_points_to_itself_does_not_loop() {
    let uid = |n: u64| Value::Uid(Uid::new(n));
    let objects = vec![
        Value::String("$null".into()),
        dict(vec![
            ("$class", uid(2)),
            ("NS.objects", Value::Array(vec![uid(1)])),
        ]),
        dict(vec![("$classname", Value::String("NSArray".into()))]),
    ];
    let a = dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$objects", Value::Array(objects)),
        ("$top", dict(vec![("root", uid(1))])),
    ]);
    let (_, _, root) = render(binary(&a)).unwrap();
    let Node::Array { items, .. } = root else {
        panic!()
    };
    assert!(matches!(&items[0], Node::Null { note: Some(n) } if n.contains("↺")));
}

/// A bookmark of `/Users/claire/Movies` on the volume `Mac`, made as Apple writes them.
pub(crate) fn bookmark() -> Vec<u8> {
    let mut body = vec![0u8; 4]; // the TOC's offset, filled in at the end
    let add = |body: &mut Vec<u8>, kind: u32, payload: &[u8]| -> u32 {
        let at = body.len() as u32;
        body.extend((payload.len() as u32).to_le_bytes());
        body.extend(kind.to_le_bytes());
        body.extend(payload);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        at
    };
    let parts: Vec<u32> = ["Users", "claire", "Movies"]
        .iter()
        .map(|p| add(&mut body, 0x0101, p.as_bytes()))
        .collect();
    let path = add(
        &mut body,
        0x0601,
        &parts
            .iter()
            .flat_map(|o| o.to_le_bytes())
            .collect::<Vec<_>>(),
    );
    let volume = add(&mut body, 0x0101, b"Mac Claire 2");
    let created = add(&mut body, 0x0400, &599_558_400.0f64.to_be_bytes());
    let uid = add(&mut body, 0x0303, &501i32.to_le_bytes());
    let toc = body.len() as u32;
    body[..4].copy_from_slice(&toc.to_le_bytes());
    let records = [
        (0x1004u32, path),
        (0x2010, volume),
        (0x1040, created),
        (0xc012, uid),
    ];
    body.extend(28u32.to_le_bytes());
    body.extend(0xFFFF_FFFEu32.to_le_bytes());
    body.extend(1u32.to_le_bytes());
    body.extend(0u32.to_le_bytes());
    body.extend((records.len() as u32).to_le_bytes());
    for (key, offset) in records {
        body.extend(key.to_le_bytes());
        body.extend(offset.to_le_bytes());
        body.extend(0u32.to_le_bytes());
    }
    let mut out = b"book".to_vec();
    out.extend(((48 + body.len()) as u32).to_le_bytes());
    out.extend(0x1004_0000u32.to_le_bytes());
    out.extend(48u32.to_le_bytes());
    out.resize(48, 0);
    out.extend(body);
    out
}

#[test]
fn a_bookmark_gives_its_path_its_volume_and_its_date() {
    let b = Bookmark::parse(&bookmark()).unwrap();
    assert_eq!(b.path().as_deref(), Some("/Users/claire/Movies"));
    let d: std::collections::BTreeMap<_, _> = b.describe().into_iter().collect();
    assert_eq!(d["volume_name"], "Mac Claire 2");
    assert_eq!(d["created"], "2020-01-01 08:00:00");
    assert_eq!(d["uid"], "501");
    // In a plist, as data: opened in place.
    let (_, _, root) = render(binary(&dict(vec![(
        "file-bookmark",
        Value::Data(bookmark()),
    )])))
    .unwrap();
    let Node::Data { what, decoded, .. } = entry(&root, "file-bookmark") else {
        panic!()
    };
    assert_eq!(what.as_deref(), Some("bookmark"));
    assert!(
        matches!(entry(decoded.as_ref().unwrap(), "path"), Node::Str { v, .. } if v == "/Users/claire/Movies")
    );
}

#[test]
fn a_damaged_plist_or_bookmark_never_panics() {
    let good = binary(&archive());
    let mut seed = 5u32;
    for _ in 0..200 {
        let mut b = good.clone();
        for _ in 0..4 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed as usize >> 4) % b.len();
            b[at] ^= (seed >> 3) as u8 | 1;
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        b.truncate(b.len() - (seed as usize >> 8) % (b.len() / 2));
        let _ = render(b);
    }
    let book = bookmark();
    for i in 0..book.len() {
        let mut b = book.clone();
        b[i] = 0xFF;
        let _ = Bookmark::parse(&b);
        let _ = Bookmark::parse(&book[..i]);
    }
    // Not a plist after all: the text viewer's.
    assert!(render(b"bplist00 garbage".to_vec()).is_none());
    assert!(!PlistViewer.accepts(b"<html><body>", "x.plist"));
    assert!(PlistViewer.accepts(
        b"<?xml version=\"1.0\"?><!DOCTYPE plist><plist version=\"1.0\">",
        "x"
    ));
}

#[test]
fn the_words_of_a_plist_are_its_keys_and_its_values() {
    let v = dict(vec![
        ("SSIDString", Value::String("Livebox-0000".into())),
        (
            "nested",
            Value::Data(binary(&dict(vec![(
                "Hint",
                Value::String("le chat".into()),
            )]))),
        ),
    ]);
    let (_, _, root) = render(binary(&v)).unwrap();
    let mut words = Vec::new();
    root.words(&mut words, 0);
    for w in ["SSIDString", "Livebox-0000", "Hint", "le chat"] {
        assert!(words.iter().any(|x| x == w), "{w}: {words:?}");
    }
}

/// A bookmark whose one array lists itself 4096 times: read in bounded time.
#[test]
fn a_bookmark_whose_array_lists_itself_is_read_in_bounded_time() {
    let n = 4096usize;
    let header = 48usize;
    let mut d = vec![0u8; header];
    d[..4].copy_from_slice(b"book");
    d[12..16].copy_from_slice(&(header as u32).to_le_bytes());
    // At `header + 4`: the array (kind 0x601), each element the array itself.
    let array_at = 4u32;
    let toc_at = 4 + 8 + 4 * n as u32;
    let mut body = Vec::new();
    body.extend(toc_at.to_le_bytes()); // offset of the table of contents
    body.extend(((4 * n) as u32).to_le_bytes());
    body.extend(0x0601u32.to_le_bytes());
    for _ in 0..n {
        body.extend(array_at.to_le_bytes());
    }
    // The table of contents: size, magic, id, next, count, then (key, offset, reserved).
    for v in [32u32, 0xFFFF_FFFE, 1, 0, 1, 0x1004, array_at, 0] {
        body.extend(v.to_le_bytes());
    }
    d.extend(body);
    let started = std::time::Instant::now();
    let b = crate::viewer::plist::Bookmark::parse(&d);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert!(b.is_some());
}

/// Objects that each list the next one twice (no cycle): read in bounded time.
#[test]
fn an_archive_whose_objects_are_shared_is_read_in_bounded_time() {
    let uid = |n: u64| Value::Uid(Uid::new(n));
    let levels = 40u64;
    let mut objects = vec![
        Value::String("$null".into()),
        dict(vec![("$classname", Value::String("NSArray".into()))]),
    ];
    for i in 0..levels {
        let next = 2 + i + 1;
        let items = if i + 1 < levels {
            vec![uid(next), uid(next)]
        } else {
            vec![Value::Integer(1.into())]
        };
        objects.push(dict(vec![
            ("$class", uid(1)),
            ("NS.objects", Value::Array(items)),
        ]));
    }
    let a = dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$objects", Value::Array(objects)),
        ("$top", dict(vec![("root", uid(2))])),
    ]);
    let started = std::time::Instant::now();
    assert!(render(binary(&a)).is_some());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

/// A date far beyond any calendar (1e30 seconds): no date, no panic.
#[test]
fn an_absurd_date_in_an_archive_is_no_date() {
    let uid = |n: u64| Value::Uid(Uid::new(n));
    let objects = vec![
        Value::String("$null".into()),
        dict(vec![("$class", uid(2)), ("NS.time", Value::Real(1e30))]),
        dict(vec![("$classname", Value::String("NSDate".into()))]),
    ];
    let a = dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$objects", Value::Array(objects)),
        ("$top", dict(vec![("root", uid(1))])),
    ]);
    let (_, _, root) = render(binary(&a)).unwrap();
    assert!(matches!(root, Node::Null { .. }), "{root:?}");
}

/// A bookmark date of 1e300 seconds: no date, no panic.
#[test]
fn an_absurd_date_in_a_bookmark_is_no_date() {
    let header = 48usize;
    let mut d = vec![0u8; header];
    d[..4].copy_from_slice(b"book");
    d[12..16].copy_from_slice(&(header as u32).to_le_bytes());
    let mut body = Vec::new();
    body.extend(20u32.to_le_bytes());
    body.extend(8u32.to_le_bytes());
    body.extend(0x0400u32.to_le_bytes());
    body.extend(1e300f64.to_be_bytes());
    for v in [32u32, 0xFFFF_FFFE, 1, 0, 1, 0x1040, 4, 0] {
        body.extend(v.to_le_bytes());
    }
    d.extend(body);
    let b = crate::viewer::plist::Bookmark::parse(&d).unwrap();
    assert!(!b.describe().iter().any(|(k, _)| k == "created"));
}

/// A binary plist of 32 arrays each naming the next twice (171 bytes, four
/// billion values once read): refused before anything is built.
#[test]
fn shared_references_that_expand_past_the_budget_are_refused() {
    let n = 32usize;
    let mut body = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for i in 0..n {
        offsets.push(body.len());
        if i + 1 < n {
            body.extend([0xA2, (i + 1) as u8, (i + 1) as u8]);
        } else {
            body.push(0x09); // true
        }
    }
    let table = body.len();
    for o in &offsets {
        body.push(*o as u8);
    }
    let mut trailer = vec![0u8; 6];
    trailer.extend([1u8, 1]);
    trailer.extend((n as u64).to_be_bytes());
    trailer.extend(0u64.to_be_bytes());
    trailer.extend((table as u64).to_be_bytes());
    body.extend(trailer);
    let err = crate::util::plist_value(&body).unwrap_err();
    assert!(err.contains("values"), "{err}");
    // Small, it is read.
    let mut ok = b"bplist00".to_vec();
    ok.push(0x09);
    ok.push(8);
    let mut tr = vec![0u8; 6];
    tr.extend([1u8, 1]);
    tr.extend(1u64.to_be_bytes());
    tr.extend(0u64.to_be_bytes());
    tr.extend(9u64.to_be_bytes());
    ok.extend(tr);
    assert_eq!(crate::util::plist_value(&ok).unwrap(), Value::Boolean(true));
}

/// An archive (`NSKeyedArchiver`) of `objects`, the first of them its root; `Uid(1)` is that one.
fn archive_of(objects: Vec<Value>) -> Value {
    let mut all = vec![Value::String("$null".into())];
    all.extend(objects);
    dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$objects", Value::Array(all)),
        ("$top", dict(vec![("root", uid(1))])),
    ])
}

fn uid(n: u64) -> Value {
    Value::Uid(Uid::new(n))
}

fn class(name: &str) -> Value {
    dict(vec![("$classname", Value::String(name.into()))])
}

/// A secret kept as a property list: a text it only wraps is a text, bytes are not, whatever they read as in digits.
#[test]
fn what_a_property_list_wraps_keeps_its_type() {
    let text = |s: &str| Some(Inside::Text(s.into()));
    assert_eq!(
        inside(&binary(&Value::String("hunter2".into()))),
        text("hunter2")
    );
    assert_eq!(
        inside(&binary(&Value::Data(b"hunter2".to_vec()))),
        text("hunter2")
    );
    assert_eq!(
        inside(&binary(&Value::Data(vec![0xff; 4]))),
        Some(Inside::Tree("ffffffff".into()))
    );
    // Neither a declaration nor a fixed first byte is asked of an XML one.
    let xml = "<plist version=\"1.0\"><string>hunter2</string></plist>";
    assert_eq!(inside(xml.as_bytes()), text("hunter2"));
    assert_eq!(
        inside(format!("\u{feff}<?xml version=\"1.0\"?>\n{xml}").as_bytes()),
        text("hunter2")
    );
    assert_eq!(inside(b"hunter2"), None);
}

/// What the viewer cuts to show it is whole there: long texts, names that differ only past what is shown.
#[test]
fn what_a_property_list_holds_is_whole_outside_the_viewer() {
    let long = format!("{}TAIL", "a".repeat(MAX_TEXT + 100));
    let v = dict(vec![
        (&format!("{long}1"), Value::String(long.clone())),
        (&format!("{long}2"), Value::Data(vec![0xff; MAX_HEX + 1])),
    ]);
    let Some(Inside::Tree(serde_json::Value::Object(map))) = inside(&binary(&v)) else {
        panic!()
    };
    assert_eq!(map.len(), 2);
    assert_eq!(map[&format!("{long}1")], serde_json::json!(long));
    assert_eq!(
        map[&format!("{long}2")],
        serde_json::json!("ff".repeat(MAX_HEX + 1))
    );
}

/// An object an archive points to is written each time it is pointed to: a small file does not unfold without end,
/// and what is not there says so.
#[test]
fn an_archive_does_not_unfold_without_end() {
    let array = |items: Vec<Value>| {
        dict(vec![
            ("$class", uid(2)),
            ("NS.objects", Value::Array(items)),
        ])
    };
    let written = |v: &Value| match inside(&binary(v)) {
        Some(Inside::Tree(json)) => json.to_string(),
        other => panic!("{other:?}"),
    };
    let big = Value::Data(vec![0xff; 64 << 10]);
    let shared = archive_of(vec![array(vec![uid(3); 2000]), class("NSArray"), big]);
    assert!(binary(&shared).len() < 80 << 10);
    let json = written(&shared);
    assert!(json.len() < MAX_WHOLE + (64 << 10), "{} bytes", json.len());
    // Itself, in itself: no null of the evidence's.
    let loops = archive_of(vec![array(vec![uid(1)]), class("NSArray")]);
    assert_eq!(written(&loops), "[\"(↺ object 1)\"]");
    // One in another, deeper than is shown.
    let mut inner = binary(&Value::String("deep".into()));
    for _ in 0..MAX_DEPTH + 3 {
        let data = dict(vec![("$class", uid(2)), ("NS.data", Value::Data(inner))]);
        inner = binary(&archive_of(vec![data, class("NSData")]));
    }
    let value = crate::util::plist_value(&inner).unwrap();
    let mut budget = Budget::default();
    tree_of(&value, 0, &mut budget);
    assert!(budget.cut);
    assert!(render(inner).is_some());
}
