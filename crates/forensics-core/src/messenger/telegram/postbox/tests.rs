use super::*;

fn key(out: &mut Vec<u8>, k: &str, t: u8) {
    out.push(k.len() as u8);
    out.extend_from_slice(k.as_bytes());
    out.push(t);
}

fn object(kind: i32, body: &[u8]) -> Vec<u8> {
    let mut o = kind.to_le_bytes().to_vec();
    o.extend_from_slice(&(body.len() as i32).to_le_bytes());
    o.extend_from_slice(body);
    o
}

#[test]
fn murmur_is_the_known_hash() {
    // mmh3.hash("foo") with seed 0, from the reference implementation.
    assert_eq!(murmur3(b"foo", 0), -156_908_512);
    assert_eq!(murmur3(b"", 0), 0);
    assert_eq!(murmur3(b"", 1), 0x514e_28b7);
    assert_ne!(
        type_hash("TelegramMediaFile"),
        type_hash("TelegramMediaImage")
    );
}

#[test]
fn a_root_object_with_every_kind_of_value_decodes() {
    let mut body = Vec::new();
    key(&mut body, "n", 0);
    body.extend_from_slice(&(-5i32).to_le_bytes());
    key(&mut body, "big", 1);
    body.extend_from_slice(&(1i64 << 40).to_le_bytes());
    key(&mut body, "ok", 2);
    body.push(1);
    key(&mut body, "d", 3);
    body.extend_from_slice(&1.5f64.to_le_bytes());
    key(&mut body, "fn", 4);
    body.extend_from_slice(&3i32.to_le_bytes());
    body.extend_from_slice("Ada".as_bytes());
    key(&mut body, "raw", 10);
    body.extend_from_slice(&2i32.to_le_bytes());
    body.extend_from_slice(&[7, 8]);
    key(&mut body, "gone", 11);
    key(&mut body, "ints", 6);
    body.extend_from_slice(&2i32.to_le_bytes());
    body.extend_from_slice(&1i32.to_le_bytes());
    body.extend_from_slice(&2i32.to_le_bytes());
    // A nested object, and an array of two.
    let mut inner = Vec::new();
    key(&mut inner, "x", 0);
    inner.extend_from_slice(&9i32.to_le_bytes());
    key(&mut body, "o", 5);
    body.extend_from_slice(&object(77, &inner));
    key(&mut body, "arr", 8);
    body.extend_from_slice(&2i32.to_le_bytes());
    body.extend_from_slice(&object(1, &inner));
    body.extend_from_slice(&object(2, &[]));

    let mut root = Vec::new();
    key(&mut root, "_", 5);
    root.extend_from_slice(&object(type_hash("TelegramUser"), &body));
    let o = decode_root(&root).unwrap();
    assert_eq!(o.kind, type_hash("TelegramUser"));
    assert_eq!(o.int("n"), Some(-5));
    assert_eq!(o.int("big"), Some(1 << 40));
    assert_eq!(o.int("ok"), Some(1));
    assert_eq!(o.double("d"), Some(1.5));
    assert_eq!(o.string("fn"), Some("Ada"));
    assert_eq!(o.bytes("raw"), Some(&[7u8, 8][..]));
    assert_eq!(o.get("gone"), Some(&Value::Nil));
    assert_eq!(o.get("ints"), Some(&Value::Int32Array(vec![1, 2])));
    assert_eq!(o.object("o").unwrap().kind, 77);
    assert_eq!(o.object("o").unwrap().int("x"), Some(9));
    assert_eq!(o.objects("arr").len(), 2);
    assert_eq!(o.objects("arr")[1].kind, 2);
    assert!(o.string("missing").is_none());
}

#[test]
fn damaged_values_never_panic() {
    let mut inner = Vec::new();
    key(&mut inner, "t", 4);
    inner.extend_from_slice(&2i32.to_le_bytes());
    inner.extend_from_slice(b"hi");
    key(&mut inner, "a", 8);
    inner.extend_from_slice(&1i32.to_le_bytes());
    inner.extend_from_slice(&object(3, &[]));
    let mut root = Vec::new();
    key(&mut root, "_", 5);
    root.extend_from_slice(&object(5, &inner));
    assert!(decode_root(&root).is_some());
    let mut seed = 3u32;
    for _ in 0..2000 {
        let mut b = root.clone();
        for _ in 0..4 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed as usize >> 4) % b.len();
            b[at] ^= (seed >> 3) as u8 | 1;
        }
        let cut = (seed as usize >> 8) % (b.len() + 1);
        let _ = decode_root(&b);
        let _ = decode_root(&b[..cut]);
    }
    // A length far beyond the data, and an object inside itself, end the decode.
    let mut huge = Vec::new();
    key(&mut huge, "_", 8);
    huge.extend_from_slice(&i32::MAX.to_le_bytes());
    assert!(decode_root(&huge).is_none());
    let mut deep = Vec::new();
    for _ in 0..40 {
        let mut level = Vec::new();
        key(&mut level, "o", 5);
        level.extend_from_slice(&object(1, &deep));
        deep = level;
    }
    let mut root = Vec::new();
    key(&mut root, "_", 5);
    root.extend_from_slice(&object(1, &deep));
    assert!(decode_root(&root).is_none());
}
