use super::*;
use std::io::Write;

fn tag(code: u16, body: &[u8]) -> Vec<u8> {
    let mut v = if body.len() < 0x3F {
        ((code << 6) | body.len() as u16).to_le_bytes().to_vec()
    } else {
        let mut h = ((code << 6) | 0x3F).to_le_bytes().to_vec();
        h.extend((body.len() as u32).to_le_bytes());
        h
    };
    v.extend(body);
    v
}

/// A 550 x 400 px frame (11000 x 8000 twips, 15 bits a field), 24 fps.
fn header_body(frames: u16) -> Vec<u8> {
    let n = 15usize;
    let mut bits = String::new();
    bits += &format!("{n:05b}");
    for v in [0i64, 11000, 0, 8000] {
        bits += &format!("{:015b}", v & ((1 << n) - 1));
    }
    while !bits.len().is_multiple_of(8) {
        bits.push('0');
    }
    let mut b: Vec<u8> = bits
        .as_bytes()
        .chunks(8)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap())
        .collect();
    b.extend([0, 24]);
    b.extend(frames.to_le_bytes());
    b
}

fn tags() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(tag(69, &[0x09, 0, 0, 0])); // AS3 + network
    t.extend(tag(2, &[0; 10]));
    t.extend(tag(2, &[0; 10]));
    t.extend(tag(6, &[0; 200])); // a long tag
                                 // Id 1, 10 frames, 320 x 240, flags, VP6.
    t.extend(tag(60, &[1, 0, 10, 0, 64, 1, 240, 0, 0, 4]));
    t.extend(tag(61, &[0; 6]));
    let mut symbols = 1u16.to_le_bytes().to_vec();
    symbols.extend(0u16.to_le_bytes());
    symbols.extend(b"com.example.Main\0");
    t.extend(tag(76, &symbols));
    t.extend(tag(72, &[0; 12]));
    t.extend(tag(64, &[0, 0, b'a', b'b', b'c', 0]));
    t.extend(tag(77, b"<x:xmpmeta/>\0"));
    // A sprite holding a DoAction.
    let mut sprite = vec![1, 0, 1, 0];
    sprite.extend(tag(12, &[0]));
    sprite.extend(tag(0, &[]));
    t.extend(tag(39, &sprite));
    t.extend(tag(1, &[]));
    t.extend(tag(0, &[]));
    t
}

fn swf(sig: &[u8; 3], version: u8) -> Vec<u8> {
    let mut body = header_body(12);
    body.extend(tags());
    let total = (8 + body.len()) as u32;
    let mut f = sig.to_vec();
    f.push(version);
    f.extend(total.to_le_bytes());
    match sig {
        b"CWS" => {
            let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            z.write_all(&body).unwrap();
            f.extend(z.finish().unwrap());
        }
        b"ZWS" => {
            // A `.lzma` file is props, dictionary size, the 8-byte size, the
            // stream; a ZWS keeps the length of what follows, then the props
            // and the dictionary size, then the stream -- no size.
            let mut w = lzma_rust2::LzmaWriter::new_use_header(
                Vec::new(),
                &lzma_rust2::LzmaOptions::default(),
                Some(body.len() as u64),
            )
            .unwrap();
            w.write_all(&body).unwrap();
            let lz = w.finish().unwrap();
            f.extend(((lz.len() - 8) as u32).to_le_bytes());
            f.extend(&lz[..5]);
            f.extend(&lz[13..]);
        }
        _ => f.extend(body),
    }
    f
}

fn value<'a>(groups: &'a [(String, Group)], code: &str) -> Option<&'a str> {
    groups
        .iter()
        .flat_map(|(_, g)| g.iter())
        .find(|(c, _)| c == code)
        .map(|(_, v)| v.as_str())
}

#[test]
fn a_swf_shows_its_header_scripts_and_content() {
    let f = swf(b"FWS", 10);
    assert!(accepts(&f, "x.swf"));
    let g = parse(&f, f.len() as u64).unwrap();
    assert_eq!(value(&g, "swfFormat"), Some("SWF 10, uncompressed (FWS)"));
    assert_eq!(value(&g, "swfFrameSize"), Some("550 × 400 px"));
    assert_eq!(value(&g, "swfFrameRate"), Some("24"));
    assert_eq!(value(&g, "swfFrameCount"), Some("12"));
    assert_eq!(
        value(&g, "swfScripts"),
        Some("ActionScript 3, network access")
    );
    assert_eq!(value(&g, "swfDocumentClass"), Some("com.example.Main"));
    assert_eq!(value(&g, "swfDebugPassword"), Some("abc"));
    assert_eq!(value(&g, "swfShapes"), Some("2"));
    assert_eq!(value(&g, "swfBitmaps"), Some("1"));
    assert_eq!(value(&g, "swfVideos"), Some("1"));
    assert_eq!(value(&g, "swfVideoCodec"), Some("VP6"));
    assert_eq!(value(&g, "swfVideoSize"), Some("320 × 240 px"));
    assert_eq!(value(&g, "swfVideoFrames"), Some("1"));
    assert_eq!(value(&g, "swfSprites"), Some("1"));
    assert_eq!(
        value(&g, "swfActionBlocks"),
        Some("1"),
        "the one inside the sprite"
    );
    assert_eq!(value(&g, "swfMetadata"), Some("<x:xmpmeta/>"));
    assert_eq!(value(&g, "swfNote"), None);
}

#[test]
fn a_zlib_swf_reads_like_an_uncompressed_one() {
    let (a, b) = (swf(b"FWS", 10), swf(b"CWS", 10));
    let (ga, gb) = (
        parse(&a, a.len() as u64).unwrap(),
        parse(&b, b.len() as u64).unwrap(),
    );
    for code in [
        "swfFrameSize",
        "swfFrameCount",
        "swfShapes",
        "swfDocumentClass",
    ] {
        assert_eq!(value(&ga, code), value(&gb, code), "{code}");
    }
    assert_eq!(value(&gb, "swfFormat"), Some("SWF 10, zlib (CWS)"));
    assert_eq!(value(&gb, "swfNote"), None);
}

#[test]
fn an_lzma_swf_reads_like_an_uncompressed_one() {
    let (a, b) = (swf(b"FWS", 13), swf(b"ZWS", 13));
    let (ga, gb) = (
        parse(&a, a.len() as u64).unwrap(),
        parse(&b, b.len() as u64).unwrap(),
    );
    for code in [
        "swfFrameSize",
        "swfFrameCount",
        "swfShapes",
        "swfDocumentClass",
        "swfActionBlocks",
        "swfDeclaredLength",
    ] {
        assert!(value(&gb, code).is_some(), "{code}");
        assert_eq!(value(&ga, code), value(&gb, code), "{code}");
    }
    assert_eq!(value(&gb, "swfFormat"), Some("SWF 13, LZMA (ZWS)"));
    assert_eq!(value(&gb, "swfNote"), None);
}

#[test]
fn an_lzma_swf_with_unusable_properties_says_so() {
    let mut f = b"ZWS".to_vec();
    f.push(13);
    f.extend(5000u32.to_le_bytes());
    f.extend([0u8; 4]);
    // A dictionary of 4 GiB: refused before anything is allocated.
    f.push(0x5D);
    f.extend(0xFFFF_FFFFu32.to_le_bytes());
    f.extend([0u8; 40]);
    let g = parse(&f, f.len() as u64).unwrap();
    assert_eq!(value(&g, "swfFormat"), Some("SWF 13, LZMA (ZWS)"));
    assert_eq!(value(&g, "swfDeclaredLength"), Some("5000"));
    assert!(value(&g, "swfNote").unwrap().contains("not"));
    assert_eq!(value(&g, "swfFrameSize"), None);
    // Cut short.
    let g = parse(&f[..10], 10).unwrap();
    assert!(value(&g, "swfNote").unwrap().contains("cut"));
}

#[test]
fn what_does_not_add_up_is_said() {
    let mut f = swf(b"FWS", 9);
    f.extend([0xAA; 30]);
    let g = parse(&f, f.len() as u64).unwrap();
    assert!(value(&g, "swfNote").unwrap().contains("the header says"));
    let cut = &f[..f.len() - 40];
    let g = parse(cut, cut.len() as u64).unwrap();
    assert!(value(&g, "swfNote").is_some());
}

#[test]
fn not_a_swf_is_not_accepted() {
    assert!(!accepts(b"FWS", "x.swf"));
    assert!(!accepts(b"FWS\x00\x00\x00\x00\x00", "x.swf"), "version 0");
    assert!(!accepts(b"GIF89a\x01\x00\x01\x00", "x.swf"));
}

#[test]
fn the_registry_gives_a_swf_to_this_viewer() {
    use crate::datasource::memory::BytesSource;
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(swf(b"CWS", 10)));
    let out = crate::viewer::ViewerRegistry::with_defaults()
        .render(&source, "panel.swf", &ViewOptions::default())
        .unwrap()
        .unwrap();
    assert_eq!(out.viewer, "swf");
    assert!(matches!(
        out.content,
        Some(ViewerContent::Properties { .. })
    ));
}

#[test]
fn damaged_swf_never_panics() {
    for f in [swf(b"FWS", 10), swf(b"CWS", 10), swf(b"ZWS", 13)] {
        for cut in 0..f.len() {
            let _ = parse(&f[..cut], f.len() as u64);
        }
        for at in 0..f.len() {
            let mut bad = f.clone();
            bad[at] = 0xFF;
            let _ = parse(&bad, f.len() as u64);
        }
    }
}

/// Sprites nested far deeper than `MAX_DEPTH` end the walk, not the stack.
#[test]
fn nested_sprites_are_bounded() {
    let mut inner = tag(0, &[]);
    for _ in 0..5000 {
        let mut body = vec![1, 0, 1, 0];
        body.extend(&inner);
        inner = tag(39, &body);
    }
    let mut body = header_body(1);
    body.extend(inner);
    let mut f = b"FWS\x0a".to_vec();
    f.extend(((8 + body.len()) as u32).to_le_bytes());
    f.extend(body);
    let g = parse(&f, f.len() as u64).unwrap();
    assert!(value(&g, "swfSprites").is_some());
}

/// A zlib stream that inflates to far more than the bound is cut at it.
#[test]
fn a_zlib_bomb_is_capped() {
    let mut body = header_body(1);
    body.resize(MAX_BODY + 1_000_000, 0);
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(&body).unwrap();
    let mut f = b"CWS\x0a".to_vec();
    f.extend(((8 + body.len()) as u32).to_le_bytes());
    f.extend(z.finish().unwrap());
    let g = parse(&f, f.len() as u64).unwrap();
    assert!(value(&g, "swfNote").unwrap().contains("capped"));
}
