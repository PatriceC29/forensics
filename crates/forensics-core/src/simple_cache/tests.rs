use super::*;
use crate::datasource::memory::BytesSource;

fn eof(flags: u32, size: u32) -> Vec<u8> {
    let mut r = EOF_MAGIC.to_le_bytes().to_vec();
    r.extend(flags.to_le_bytes());
    r.extend(0u32.to_le_bytes());
    r.extend(size.to_le_bytes());
    r.extend(0u32.to_le_bytes());
    r
}

/// An entry: key, body, headers, with or without the key's hash.
fn entry(key: &str, body: &[u8], headers: &[u8], sha: bool) -> Vec<u8> {
    let mut f = MAGIC.to_le_bytes().to_vec();
    f.extend(5u32.to_le_bytes());
    f.extend((key.len() as u32).to_le_bytes());
    f.extend(0u32.to_le_bytes());
    f.extend(0u32.to_le_bytes());
    f.extend(key.as_bytes());
    f.extend(body);
    // The size of this record is not kept (only the headers' is).
    f.extend(eof(0, 0));
    f.extend(headers);
    if sha {
        f.extend([7; 32]);
    }
    f.extend(eof(
        if sha { FLAG_HAS_KEY_SHA256 } else { 0 },
        headers.len() as u32,
    ));
    f
}

#[test]
fn the_body_is_found_with_and_without_the_keys_hash() {
    for sha in [false, true] {
        let key = "https://_media_cache_v2_.whatsapp.com/lru-media-array-buffer-cache_ab%2Fc%3D";
        let file = entry(key, b"\xff\xd8JPEG", b"HTTP/1.1 200", sha);
        let e = parse(&BytesSource::new(file.clone())).unwrap();
        assert_eq!(e.key, key);
        assert_eq!(
            &file[e.body.start as usize..e.body.end as usize],
            b"\xff\xd8JPEG"
        );
        assert_eq!(whatsapp_media_id(&e.key).as_deref(), Some("ab/c="));
    }
    // An empty body, and files that are not entries.
    let empty = entry("k", b"", b"h", false);
    let body = parse(&BytesSource::new(empty)).unwrap().body;
    assert_eq!(body.end - body.start, 0);
    assert!(parse(&BytesSource::new(vec![0; 100])).is_none());
    assert_eq!(whatsapp_media_id("https://x/other"), None);
}

#[test]
fn damaged_entries_never_panic() {
    let file = entry("https://a.example/x", b"body bytes", b"headers", true);
    for n in 0..file.len() {
        let _ = parse(&BytesSource::new(file[..n].to_vec()));
    }
    for i in 0..file.len() {
        let mut hurt = file.clone();
        hurt[i] ^= 0xff;
        let _ = parse(&BytesSource::new(hurt));
    }
}
