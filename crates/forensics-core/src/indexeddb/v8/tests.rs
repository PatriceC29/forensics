use super::*;

fn s(text: &str) -> Vec<u8> {
    let mut v = vec![b'"', text.len() as u8];
    v.extend_from_slice(text.as_bytes());
    v
}

#[test]
fn objects_arrays_and_scalars_read() {
    let mut b = vec![0xff, 0x10, b'o'];
    b.extend(s("id"));
    b.extend(s("abc"));
    b.extend(s("n"));
    b.extend([b'I', 0x06]); // zigzag 3
    b.extend(s("when"));
    b.push(b'D');
    b.extend(1.5e12f64.to_le_bytes());
    b.extend(s("tags"));
    b.extend([b'A', 2]);
    b.extend(s("x"));
    b.push(b'T');
    b.extend([b'$', 0, 2]);
    b.extend(s("none"));
    b.push(b'_');
    // Two-byte text, after the padding byte that aligns it.
    b.extend(s("w"));
    b.extend([0, b'c', 4, b'h', 0, 0xe9, 0]);
    b.extend([b'{', 6]);
    let v = parse(&b).unwrap();
    assert_eq!(v.str_of("id"), Some("abc"));
    assert_eq!(v.get("n").and_then(Value::as_i64), Some(3));
    assert_eq!(v.get("when"), Some(&Value::Date(1.5e12)));
    assert_eq!(
        v.get("tags"),
        Some(&Value::Array(vec![
            Value::String("x".into()),
            Value::Bool(true)
        ]))
    );
    assert_eq!(v.get("none"), Some(&Value::Undefined));
    assert_eq!(v.str_of("w"), Some("hé"));
}

#[test]
fn a_buffer_with_its_view_is_the_viewed_bytes() {
    // ArrayBuffer of 4 bytes, a Uint8Array view of bytes 1..3 (flags: v >= 14).
    let b = [0xff, 0x10, b'B', 4, 1, 2, 3, 4, b'V', b'B', 1, 2, 0];
    assert_eq!(parse(&b), Some(Value::Bytes(vec![2, 3])));
    // A view that reaches beyond its buffer is no value.
    let bad = [0xff, 0x10, b'B', 2, 1, 2, b'V', b'B', 1, 9, 0];
    assert_eq!(parse(&bad), None);
    // A second view of a buffer already read: a reference to it, then the view
    // (not followed, read past).
    let shared = [
        0xff, 0x10, b'A', 2, b'B', 2, 1, 2, b'V', b'B', 0, 1, 0, b'^', 1, b'V', b'B', 1, 1, 0,
        b'$', 0, 2,
    ];
    assert_eq!(
        parse(&shared),
        Some(Value::Array(vec![Value::Bytes(vec![1]), Value::Undefined]))
    );
}

#[test]
fn a_host_object_a_loop_and_junk_are_errors_not_panics() {
    assert_eq!(parse(&[0xff, 0x10, b'\\', b'K']), None);
    // Objects nested deeper than allowed.
    let mut deep = vec![0xff, 0x10];
    deep.extend(std::iter::repeat_n(b'o', 5000));
    assert_eq!(parse(&deep), None);
    for n in 0..64u8 {
        let junk: Vec<u8> = (0..200u32).map(|i| (i as u8).wrapping_mul(n | 1)).collect();
        let _ = parse(&junk);
    }
}

#[test]
fn damaged_streams_never_panic() {
    let mut b = vec![0xff, 0x10, b'o'];
    b.extend(s("a"));
    b.extend([b'A', 1, b'U', 5, b'$', 0, 1]);
    b.extend(s("m"));
    b.extend([b';']);
    b.extend(s("k"));
    b.extend(s("v"));
    b.extend([b':', 2, b'{', 2]);
    assert!(parse(&b).is_some());
    for n in 0..b.len() {
        let _ = parse(&b[..n]);
    }
    for i in 0..b.len() {
        let mut hurt = b.clone();
        hurt[i] ^= 0xff;
        let _ = parse(&hurt);
    }
}

#[test]
fn endless_prefixes_and_holes_are_bounded() {
    // Version prefixes one after the other count as nesting: no stack overflow.
    let mut prefixes = Vec::new();
    for _ in 0..20_000 {
        prefixes.extend([0xff, 0x10]);
    }
    assert_eq!(parse(&prefixes), None);
    // So do "verify object count" prefixes.
    let mut verifies = vec![0xff, 0x10];
    for _ in 0..20_000 {
        verifies.extend([b'?', 0]);
    }
    assert_eq!(parse(&verifies), None);
    // An array of holes is charged like any other values.
    let mut holes = vec![0xff, 0x10, b'A'];
    holes.extend([0x80, 0xdc, 0x8f, 0x01]); // 2 400 000 elements
    holes.extend(std::iter::repeat_n(b'-', 2_400_000));
    assert_eq!(parse(&holes), None);
}
