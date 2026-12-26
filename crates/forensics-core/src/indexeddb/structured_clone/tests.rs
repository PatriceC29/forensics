use super::*;

fn w(tag: u32, datum: u32) -> Vec<u8> {
    let mut v = datum.to_le_bytes().to_vec();
    v.extend(tag.to_le_bytes());
    v
}

fn latin1(text: &str) -> Vec<u8> {
    let mut v = w(STRING, 0x8000_0000 | text.len() as u32);
    v.extend(text.bytes());
    v.resize(v.len().div_ceil(8) * 8, 0);
    v
}

fn utf16(text: &str) -> Vec<u8> {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut v = w(STRING, units.len() as u32);
    v.extend(units.iter().flat_map(|u| u.to_le_bytes()));
    v.resize(v.len().div_ceil(8) * 8, 0);
    v
}

fn stream(body: Vec<Vec<u8>>) -> Vec<u8> {
    let mut v = w(HEADER, 3);
    for part in body {
        v.extend(part);
    }
    v
}

#[test]
fn an_object_with_every_scalar_reads() {
    let b = stream(vec![
        w(OBJECT, 0),
        latin1("activity"),
        w(OBJECT, 0),
        latin1("hasMore"),
        w(BOOLEAN, 0),
        latin1("n"),
        w(INT32, (-7i32) as u32),
        latin1("nothing"),
        w(NULL, 0),
        latin1("later"),
        w(UNDEFINED, 0),
        latin1("name"),
        utf16("Opérateurs ✓"),
        latin1("ts"),
        // A double is the word itself.
        1_607_072_399.5f64.to_bits().to_le_bytes().to_vec(),
        latin1("when"),
        w(DATE, 0),
        1.5e12f64.to_bits().to_le_bytes().to_vec(),
        w(END_OF_KEYS, 0),
        w(END_OF_KEYS, 0),
    ]);
    let v = parse(&b).unwrap();
    let a = v.get("activity").unwrap();
    assert_eq!(a.get("hasMore"), Some(&Value::Bool(false)));
    assert_eq!(a.get("n"), Some(&Value::Int(-7)));
    assert_eq!(a.get("nothing"), Some(&Value::Null));
    assert_eq!(a.get("later"), Some(&Value::Undefined));
    assert_eq!(a.str_of("name"), Some("Opérateurs ✓"));
    assert_eq!(a.get("ts").and_then(Value::as_f64), Some(1_607_072_399.5));
    assert_eq!(a.get("when"), Some(&Value::Date(1.5e12)));
}

#[test]
fn arrays_maps_and_sets_read_and_holes_stay_holes() {
    let b = stream(vec![
        w(OBJECT, 0),
        latin1("items"),
        w(ARRAY, 3),
        w(INT32, 0),
        latin1("a"),
        w(INT32, 2),
        latin1("c"),
        w(END_OF_KEYS, 0),
        latin1("map"),
        w(MAP, 0),
        latin1("k"),
        w(INT32, 1),
        w(END_OF_KEYS, 0),
        latin1("set"),
        w(SET, 0),
        latin1("x"),
        w(END_OF_KEYS, 0),
        latin1("again"),
        w(BACK_REFERENCE, 1),
        w(END_OF_KEYS, 0),
    ]);
    let v = parse(&b).unwrap();
    assert_eq!(
        v.get("items"),
        Some(&Value::Array(vec![
            Value::String("a".into()),
            Value::Undefined,
            Value::String("c".into())
        ]))
    );
    assert_eq!(v.get("map").and_then(|m| m.get("k")), Some(&Value::Int(1)));
    assert_eq!(
        v.get("set"),
        Some(&Value::Array(vec![Value::String("x".into())]))
    );
    assert_eq!(v.get("again"), Some(&Value::Null));
}

#[test]
fn what_is_not_a_clone_or_holds_an_unknown_kind_is_none_and_nothing_panics() {
    assert!(parse(&[]).is_none());
    assert!(parse(b"\xff\x14\xff\x0f").is_none());
    // Not announced by the header.
    assert!(parse(&w(NULL, 0)).is_none());
    // A kind not read (a typed array).
    assert!(parse(&stream(vec![w(0xFFFF_0020, 1)])).is_none());
    // Cut anywhere.
    let b = stream(vec![
        w(OBJECT, 0),
        latin1("key"),
        w(INT32, 1),
        w(END_OF_KEYS, 0),
    ]);
    for n in 0..b.len() {
        let _ = parse(&b[..n]);
    }
    // A string longer than the stream; an array that announces far too much; nesting without end.
    assert!(parse(&stream(vec![
        w(OBJECT, 0),
        w(STRING, 0x8000_0000 | 1_000_000)
    ]))
    .is_none());
    let huge = stream(vec![
        w(ARRAY, u32::MAX),
        w(INT32, u32::MAX - 1),
        w(INT32, 1),
        w(END_OF_KEYS, 0),
    ]);
    assert_eq!(parse(&huge), Some(Value::Array(vec![])));
    let mut deep = vec![w(OBJECT, 0)];
    for _ in 0..200 {
        deep.push(latin1("a"));
        deep.push(w(OBJECT, 0));
    }
    assert!(parse(&stream(deep)).is_none());
}

fn literal_block(data: &[u8]) -> Vec<u8> {
    // Snappy's raw block of one literal: the length, then the literal's tag.
    let mut v = vec![data.len() as u8];
    if data.len() <= 60 {
        v.push(((data.len() - 1) as u8) << 2);
    } else {
        v.extend([60 << 2, (data.len() - 1) as u8]);
    }
    v.extend(data);
    v
}

#[test]
fn snappys_framing_and_a_raw_block_are_unwrapped() {
    let data: Vec<u8> = (0..=99u8).collect();
    let raw = literal_block(&data);
    assert_eq!(unsnappy(&raw), Some(data.clone()));
    let mut framed = b"\xff\x06\x00\x00sNaPpY".to_vec();
    for (kind, body) in [
        (0x00u8, [vec![0; 4], raw.clone()].concat()),
        (0x01, [vec![0; 4], b"tail".to_vec()].concat()),
        (0xfe, vec![1, 2, 3]),
    ] {
        framed.push(kind);
        framed.extend((body.len() as u32).to_le_bytes()[..3].iter());
        framed.extend(body);
    }
    let out = unsnappy(&framed).unwrap();
    assert_eq!(&out[..100], &data[..]);
    assert_eq!(&out[100..], b"tail");
    // A reserved chunk, a cut chunk: nothing.
    let mut bad = b"\xff\x06\x00\x00sNaPpY".to_vec();
    bad.extend([0x02, 0, 0, 0]);
    assert!(unsnappy(&bad).is_none());
    assert!(unsnappy(&framed[..framed.len() - 2]).is_none());
}

/// The state a real Firefox kept (`FORENSICS_FF_CLONE`: a file of `<hash>.files/`).
#[test]
#[ignore]
fn real_firefox_clone() {
    let Ok(path) = std::env::var("FORENSICS_FF_CLONE") else {
        return;
    };
    let bytes = std::fs::read(path).unwrap();
    let t = std::time::Instant::now();
    let inflated = unsnappy(&bytes).unwrap();
    eprintln!("{} bytes inflated in {:?}", inflated.len(), t.elapsed());
    let t = std::time::Instant::now();
    let v = parse(&inflated).unwrap();
    eprintln!("parsed in {:?}: {} keys", t.elapsed(), v.keys().len());
    for k in ["teams", "members", "messages", "channels", "files"] {
        eprintln!("{k}: {:?}", v.get(k).map(|x| x.keys().len()));
    }
}
