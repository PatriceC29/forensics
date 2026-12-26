use super::*;
use crate::datasource::memory::BytesSource;

/// A Chromium `HttpResponseInfo` pickle: size, flags, two times, the headers.
fn pickle(headers: &str, extra: bool) -> Vec<u8> {
    let mut body = vec![];
    body.extend(0x0001_0000u32.to_le_bytes());
    if extra {
        body.extend(7u32.to_le_bytes());
    }
    body.extend(13_340_000_000_000_000i64.to_le_bytes());
    body.extend(13_340_000_000_100_000i64.to_le_bytes());
    body.extend((headers.len() as u32).to_le_bytes());
    body.extend(headers.as_bytes());
    while body.len() % 4 != 0 {
        body.push(0);
    }
    let mut out = (body.len() as u32).to_le_bytes().to_vec();
    out.extend(body);
    out
}

#[test]
fn a_chromium_response_gives_its_status_headers_and_times() {
    for extra in [false, true] {
        let r = chromium_response(&pickle(
            "HTTP/1.1 200\0content-type: image/png\0Content-Encoding: gzip\0\0",
            extra,
        ))
        .unwrap();
        assert_eq!(r.response.status(), Some(200));
        assert_eq!(r.response.header("Content-Type"), Some("image/png"));
        assert_eq!(r.response.header("content-encoding"), Some("gzip"));
        assert_eq!(r.request_time, Some(13_340_000_000_000_000));
        assert_eq!(r.response_time, Some(13_340_000_000_100_000));
    }
    // Not a response, and every cut of one: nothing, no panic.
    assert_eq!(chromium_response(b"\x0a\x02v1"), None);
    let p = pickle("HTTP/1.1 404\0\0", false);
    for n in 0..p.len() {
        let _ = chromium_response(&p[..n]);
    }
}

/// A `cache2` file: the body, the metadata (version 3), its offset.
fn cache2(body: &[u8], key: &str, elements: &[(&str, &str)]) -> Vec<u8> {
    let mut out = body.to_vec();
    let offset = out.len() as u32;
    out.extend([0u8; 4]); // the metadata's hash
    for _ in 0..(body.len() as u64).div_ceil(256 << 10) {
        out.extend([0u8; 2]);
    }
    for w in [3u32, 5, 1_700_000_000, 1_690_000_000, 0, 1_800_000_000] {
        out.extend(w.to_be_bytes());
    }
    out.extend((key.len() as u32).to_be_bytes());
    out.extend(0u32.to_be_bytes());
    out.extend(key.as_bytes());
    out.push(0);
    for (n, v) in elements {
        out.extend(n.as_bytes());
        out.push(0);
        out.extend(v.as_bytes());
        out.push(0);
    }
    out.extend(offset.to_be_bytes());
    out
}

#[test]
fn a_firefox_entry_gives_its_key_dates_and_response() {
    let file = cache2(
        b"<html>hi</html>",
        "O^partitionKey=%28https%2Ca.example%29,a,:https://a.example,:https://a.example/page?x=1",
        &[
            ("request-method", "GET"),
            (
                "response-head",
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: x\r\n",
            ),
        ],
    );
    let e = firefox_entry(&BytesSource::new(file.clone())).unwrap();
    assert_eq!(e.url(), "https://a.example/page?x=1");
    assert_eq!(e.body_len, 15);
    assert_eq!((e.fetch_count, e.last_fetched), (5, 1_700_000_000));
    assert_eq!(e.response.as_ref().unwrap().status(), Some(200));
    assert_eq!(
        e.response.as_ref().unwrap().header("content-type"),
        Some("text/html")
    );
    // Cut or damaged: nothing, no panic.
    for n in 0..file.len() {
        let _ = firefox_entry(&BytesSource::new(file[..n].to_vec()));
    }
    let mut bad = file.clone();
    let at = bad.len() - 1;
    bad[at] ^= 0x55;
    let _ = firefox_entry(&BytesSource::new(bad));
}

#[test]
fn a_body_is_decoded_by_its_encoding() {
    use std::io::Write;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(b"plain text").unwrap();
    let gz = gz.finish().unwrap();
    assert_eq!(
        decoded_body(gz, Some("gzip"), 1 << 20).unwrap(),
        b"plain text"
    );
    assert_eq!(
        decoded_body(b"as is".to_vec(), None, 1 << 20).unwrap(),
        b"as is"
    );
    // Brotli and zstd (made by the reference tools: `brotli`, `zstd`).
    let br: &[u8] = &[
        0x8f, 0x04, 0x80, 0x70, 0x6c, 0x61, 0x69, 0x6e, 0x20, 0x74, 0x65, 0x78, 0x74, 0x03,
    ];
    assert_eq!(
        decoded_body(br.to_vec(), Some("br"), 1 << 20).unwrap(),
        b"plain text"
    );
    let zst: &[u8] = &[
        0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58, 0x51, 0x00, 0x00, 0x70, 0x6c, 0x61, 0x69, 0x6e, 0x20,
        0x74, 0x65, 0x78, 0x74,
    ];
    assert_eq!(
        decoded_body(zst.to_vec(), Some("zstd"), 1 << 20).unwrap(),
        b"plain text"
    );
    // Damaged: nothing, no panic; a dictionary's encoding: not decoded.
    let _ = decoded_body(br[..5].to_vec(), Some("br"), 1 << 20);
    let _ = decoded_body(zst[..9].to_vec(), Some("zstd"), 1 << 20);
    // Nothing to decode: an empty body, whatever its encoding says.
    assert_eq!(
        decoded_body(Vec::new(), Some("gzip"), 1 << 20).unwrap(),
        b""
    );
    // A shared dictionary's encoding: plain already (Chromium decoded it before
    // caching), unless the body starts with its signature.
    assert_eq!(
        decoded_body(b"{}".to_vec(), Some("dcb"), 1 << 20).unwrap(),
        b"{}"
    );
    assert_eq!(
        decoded_body(b"\xffDCBhash...".to_vec(), Some("dcb"), 1 << 20),
        None
    );
    assert_eq!(
        decoded_body(vec![0x5e, 0x2a, 0x4d, 0x18, 0x20], Some("dcz"), 1 << 20),
        None
    );
}

/// `FORENSICS_CACHE_DIR`: a folder of simple cache entries copied out of an
/// extraction (`<16 hex>_0`): each one's response read and its body opened as
/// the embedded reader opens it, counted.
#[test]
#[ignore]
fn real_simple_cache_responses() {
    use std::sync::Arc;
    let Ok(dir) = std::env::var("FORENSICS_CACHE_DIR") else {
        return;
    };
    let (mut entries, mut responses, mut bodies, mut refused) = (0, 0, 0, 0);
    let mut by: std::collections::BTreeMap<String, usize> = Default::default();
    for f in std::fs::read_dir(&dir).unwrap().flatten() {
        let name = f.file_name().to_string_lossy().into_owned();
        let bytes = std::fs::read(f.path()).unwrap();
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
        let Some(e) = crate::simple_cache::parse(src.as_ref()) else {
            continue;
        };
        entries += 1;
        let info = src.read_range(e.headers.clone()).unwrap();
        let Some(r) = chromium_response(&info) else {
            continue;
        };
        responses += 1;
        if responses <= 3 {
            println!(
                "{name}: {} {:?} {:?} {:?}",
                r.response.status_line,
                r.response.header("content-type"),
                r.response.header("content-encoding"),
                r.response_time
            );
        }
        if let Ok(Some(fs)) = crate::filesystem::embedded::open(src, Some(&name)) {
            for el in fs.read_dir("/").unwrap_or_default() {
                bodies += 1;
                let ext = el.name.rsplit_once('.').map_or("", |(_, x)| x).to_string();
                *by.entry(ext).or_default() += 1;
                if let Err(e) = fs.open_file(&format!("/{}", el.name)) {
                    refused += 1;
                    println!(
                        "  not readable: {name} {:?} {:?}: {e}",
                        r.response.header("content-encoding"),
                        r.response.header("content-type")
                    );
                }
            }
        }
    }
    println!("{entries} entries, {responses} responses, {bodies} bodies ({refused} not readable): {by:?}");
}

#[test]
fn headers_kept_as_text_are_read() {
    let r = text_response(b"\x01\x02HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\n\r\n\0").unwrap();
    assert_eq!(r.status(), Some(200));
    assert_eq!(r.header("content-type"), Some("image/gif"));
    assert_eq!(text_response(b"no headers"), None);
}
