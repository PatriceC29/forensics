use super::*;

fn utf16be(s: &str) -> Vec<u8> {
    let mut out = vec![s.encode_utf16().count() as u8];
    out.extend(s.encode_utf16().flat_map(u16::to_be_bytes));
    out
}

fn stream(id: &str) -> Vec<u8> {
    // Version of the record, Blink's wrapper (with a trailer), V8: {id: <id>}.
    let mut v = vec![5, 0xff, 0x15, 0xfe];
    v.extend([0; 12]);
    v.extend([0xff, 0x10, b'o', b'"', 2, b'i', b'd', b'"', id.len() as u8]);
    v.extend(id.as_bytes());
    v.extend([b'{', 1]);
    v
}

#[test]
fn a_store_is_found_by_its_names_and_its_records_read() {
    let mut records = BTreeMap::new();
    // Database "model" is id 2 of the origin; its store "chat" is id 7.
    let mut name = prefix(0, 0, 0);
    name.push(NAME);
    name.extend(utf16be("https_web.example_0@1"));
    name.extend(utf16be("model"));
    records.insert(name, vec![2]);
    let mut meta = prefix(2, 0, 0);
    meta.push(STORE_META);
    meta.extend([7, 0]);
    records.insert(
        meta,
        "chat".encode_utf16().flat_map(u16::to_be_bytes).collect(),
    );
    for (key, id) in [(1u8, "a@c.us"), (2, "b@g.us")] {
        let mut k = prefix(2, 7, RECORDS);
        k.extend([0x03, key]);
        records.insert(k, stream(id));
    }
    // Another index and another store are not the records.
    let mut other = prefix(2, 7, 31);
    other.push(9);
    records.insert(other, stream("no"));
    let mut host = prefix(2, 7, RECORDS);
    host.push(0x09);
    records.insert(host, vec![1, 0xff, 0x15, 0xff, 0x10, b'\\', b'K']);

    let db = IndexedDb::new(records);
    assert_eq!(db.database_names(), vec!["model"]);
    assert_eq!(db.store_names("model"), vec!["chat"]);
    let (values, skipped) = db.store("model", "chat");
    assert_eq!(skipped, 1, "the host object is counted");
    let ids: Vec<_> = values.iter().filter_map(|v| v.str_of("id")).collect();
    assert_eq!(ids, vec!["a@c.us", "b@g.us"]);
    assert_eq!(db.store("model", "nothing"), (Vec::new(), 0));
    assert_eq!(db.store("nothing", "chat"), (Vec::new(), 0));
}

#[test]
fn ids_take_the_least_bytes_and_come_back() {
    for (d, s, i) in [(0, 0, 0), (2, 8, 1), (300, 70_000, 31), (1, 255, 256)] {
        let p = prefix(d, s, i);
        assert_eq!(split_prefix(&p), Some((d, s, i, p.len())));
    }
    assert_eq!(split_prefix(&[]), None);
    assert_eq!(split_prefix(&[0xff, 1]), None);
}

#[test]
fn damaged_records_never_panic() {
    let good = stream("x@c.us");
    for n in 0..good.len() {
        let _ = record_value(&good[..n]);
    }
    for i in 0..good.len() {
        let mut hurt = good.clone();
        hurt[i] ^= 0xff;
        let _ = record_value(&hurt);
    }
    let mut records = BTreeMap::new();
    for i in 0..200u32 {
        records.insert(
            (0..(i % 17 + 1)).map(|j| (i * 7 + j * 13) as u8).collect(),
            (0..(i % 29)).map(|j| (i + j) as u8).collect(),
        );
    }
    let db = IndexedDb::new(records);
    let _ = db.database_names();
}

/// A real IndexedDB folder (`FORENSICS_IDB_DIR`): its databases, stores and how
/// many records of each read.
#[test]
#[ignore]
fn real_indexeddb_folder() {
    let Ok(dir) = std::env::var("FORENSICS_IDB_DIR") else {
        return;
    };
    let files: Vec<(String, std::sync::Arc<dyn crate::datasource::DataSource>)> =
        std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| {
                (
                    e.file_name().to_string_lossy().to_string(),
                    std::sync::Arc::new(crate::datasource::memory::BytesSource::new(
                        std::fs::read(e.path()).unwrap(),
                    )) as std::sync::Arc<dyn crate::datasource::DataSource>,
                )
            })
            .collect();
    let started = std::time::Instant::now();
    let db = IndexedDb::new(crate::leveldb::read(&files));
    eprintln!("read in {:?}", started.elapsed());
    for name in db.database_names() {
        for store in db.store_names(name) {
            let (values, skipped) = db.store(name, store);
            if !values.is_empty() || skipped > 0 {
                eprintln!("{name}.{store}: {} read, {skipped} skipped", values.len());
            }
        }
    }
}

/// A real blob of an IndexedDB (`FORENSICS_IDB_BLOB`: a file of `….indexeddb.blob/`):
/// the value it holds, as a tree of keys (`FORENSICS_IDB_DEPTH`, default 3).
#[test]
#[ignore]
fn real_indexeddb_blob() {
    let Ok(path) = std::env::var("FORENSICS_IDB_BLOB") else {
        return;
    };
    let depth: usize = std::env::var("FORENSICS_IDB_DEPTH")
        .ok()
        .and_then(|d| d.parse().ok())
        .unwrap_or(3);
    let bytes = std::fs::read(path).unwrap();
    // Blink's version tag, then the V8 stream.
    let body = if bytes.first() == Some(&0xff) {
        &bytes[2..]
    } else {
        &bytes[..]
    };
    let started = std::time::Instant::now();
    let value = v8::parse(body);
    eprintln!("parsed {:?} in {:?}", value.is_some(), started.elapsed());
    fn show(v: &Value, name: &str, depth: usize, level: usize) {
        let pad = "  ".repeat(level);
        match v {
            Value::Object(entries) => {
                eprintln!("{pad}{name}: object({})", entries.len());
                if depth > 0 {
                    for (k, c) in entries.iter().take(1000) {
                        show(c, k, depth - 1, level + 1);
                    }
                }
            }
            Value::Array(items) => {
                eprintln!("{pad}{name}: array({})", items.len());
                if depth > 0 {
                    if let Some(first) = items.first() {
                        show(first, "[0]", depth - 1, level + 1);
                    }
                }
            }
            Value::String(s) => {
                eprintln!("{pad}{name}: {:?}", s.chars().take(60).collect::<String>())
            }
            other => eprintln!("{pad}{name}: {other:?}"),
        }
    }
    if let Some(mut v) = value {
        // `FORENSICS_IDB_KEY=messages.byChannel`: start at a path of the tree.
        for key in std::env::var("FORENSICS_IDB_KEY")
            .unwrap_or_default()
            .split('.')
            .filter(|k| !k.is_empty())
        {
            v = v.get(key).cloned().unwrap_or(Value::Null);
        }
        show(&v, "root", depth, 0);
    }
}

#[test]
fn keys_are_read_as_text() {
    let mut s = vec![1, 2];
    s.extend("ké".encode_utf16().flat_map(u16::to_be_bytes));
    assert_eq!(key_text(&s).as_deref(), Some("ké"));
    let mut n = vec![3];
    n.extend(42.0f64.to_le_bytes());
    assert_eq!(key_text(&n).as_deref(), Some("42"));
    let mut d = vec![2];
    d.extend(1_700_000_000_000.0f64.to_le_bytes());
    assert_eq!(key_text(&d).as_deref(), Some("2023-11-14 22:13:20"));
    // An array of a number and bytes.
    let mut a = vec![4, 2];
    a.extend(&n);
    a.extend([6, 2, 0xab, 0xcd]);
    assert_eq!(key_text(&a).as_deref(), Some("[42, abcd]"));
    // Trailing bytes or a cut key: no text.
    assert_eq!(key_text(&[3, 1, 2]), None);
    assert_eq!(key_text(&[1, 2, 0]), None);
}

#[test]
fn a_records_blobs_are_found_by_its_key() {
    let db = fixture::database("d", vec![("s", vec![fixture::J::S("v")])]);
    let mut records = db.records.clone();
    // The record's user key is `03 00` (the fixture's); its blob list: a Blob
    // (not a file) number 0x123, type "image/png", 9 bytes.
    let mut key = prefix(2, 1, BLOB_ENTRIES);
    key.extend([0x03, 0]);
    let mut list = vec![0, 0xa3, 0x02, 9];
    list.extend("image/png".encode_utf16().flat_map(u16::to_be_bytes));
    list.push(9);
    records.insert(key, list);
    let db = IndexedDb::new(records);
    let e = db.entries("d", "s", 10);
    assert_eq!(e.len(), 1);
    assert_eq!(
        e[0].blobs,
        vec![Blob {
            path: "2/01/123".into(),
            mime: "image/png".into(),
            size: Some(9),
            name: None,
        }]
    );
    assert_eq!(e[0].value.as_ref().and_then(|v| v.as_str()), Some("v"));
    // Cut lists give what came before; none panics.
    for n in 0..20 {
        let mut b = vec![0, 0xa3, 0x02, 9];
        b.extend("image/png".encode_utf16().flat_map(u16::to_be_bytes));
        b.push(9);
        let _ = blob_infos(&b[..n.min(b.len())], 2);
    }
}

#[test]
fn a_compressed_value_is_inflated() {
    // Blink's wrapper, `02`, then a raw Snappy block holding the inner wrapper
    // and V8's "s" (a literal of 6 bytes).
    let inner = [0xff, 0x15, 0xff, 0x0f, b'"', 1, b's'];
    let mut b = vec![
        0xff,
        0x11,
        0x02,
        inner.len() as u8,
        ((inner.len() as u8 - 1) << 2),
    ];
    b.extend(inner);
    assert_eq!(
        wrapped_value(&b).as_ref().and_then(|v| v.as_str()),
        Some("s")
    );
    // A compressed value inside a compressed one is not followed.
    let mut twice = vec![0xff, 0x11, 0x02, b.len() as u8, ((b.len() as u8 - 1) << 2)];
    twice.extend(&b);
    assert_eq!(wrapped_value(&twice), None);
}
