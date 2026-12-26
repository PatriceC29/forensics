use std::io::Cursor;
use std::sync::Arc;

use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};

use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;

/// A deterministic "photograph": a few soft blobs of random colours over a
/// plain ground, `seed` choosing which.
fn scene(seed: u64, w: u32, h: u32) -> RgbaImage {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s >> 11) as f32 / (1u64 << 53) as f32
    };
    let blobs: Vec<(f32, f32, f32, [f32; 3])> = (0..9)
        .map(|_| {
            (
                next() * w as f32,
                next() * h as f32,
                (0.08 + next() * 0.25) * w.min(h) as f32,
                [next() * 255.0, next() * 255.0, next() * 255.0],
            )
        })
        .collect();
    let base = [next() * 255.0, next() * 255.0, next() * 255.0];
    // Soft texture over everything, as a photograph has (no flat patch).
    let waves: Vec<(f32, f32, f32)> = (0..4)
        .map(|_| {
            (
                3.0 + next() * 14.0,
                3.0 + next() * 14.0,
                next() * std::f32::consts::TAU,
            )
        })
        .collect();
    RgbaImage::from_fn(w, h, |x, y| {
        let (u, v) = (x as f32 / w as f32, y as f32 / h as f32);
        let texture: f32 = waves
            .iter()
            .map(|(fx, fy, p)| (fx * u + fy * v + p).sin() * 9.0)
            .sum();
        let mut c = [base[0] + texture, base[1] + texture, base[2] + texture];
        for (bx, by, r, col) in &blobs {
            let d = ((x as f32 - bx).powi(2) + (y as f32 - by).powi(2)).sqrt();
            let k = (1.0 - d / r).clamp(0.0, 1.0);
            for i in 0..3 {
                c[i] = c[i] * (1.0 - k) + col[i] * k;
            }
        }
        Rgba([
            c[0].clamp(0.0, 255.0) as u8,
            c[1].clamp(0.0, 255.0) as u8,
            c[2].clamp(0.0, 255.0) as u8,
            255,
        ])
    })
}

fn base_of(img: &RgbaImage) -> Base {
    Base::from_rgba8(img.width() as usize, img.height() as usize, img.as_raw()).unwrap()
}

fn all(img: &RgbaImage, orientations: bool) -> Hashed {
    hash(&base_of(img), &Algorithm::ALL, orientations)
}

fn of(h: &Hashed, a: Algorithm) -> &[u8] {
    &h.hashes.iter().find(|(x, _)| *x == a).unwrap().1[0]
}

fn jpeg_roundtrip(img: &RgbaImage, quality: u8) -> RgbaImage {
    let mut out = Cursor::new(Vec::new());
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality)
        .encode(
            DynamicImage::ImageRgba8(img.clone()).to_rgb8().as_raw(),
            img.width(),
            img.height(),
            image::ExtendedColorType::Rgb8,
        )
        .unwrap();
    image::load_from_memory_with_format(out.get_ref(), ImageFormat::Jpeg)
        .unwrap()
        .to_rgba8()
}

fn distances(a: &Hashed, b: &Hashed) -> Vec<(Algorithm, u32)> {
    Algorithm::ALL
        .into_iter()
        .map(|al| (al, hamming(of(a, al), of(b, al))))
        .collect()
}

#[test]
fn hash_sizes_and_names() {
    let h = all(&scene(1, 200, 150), false);
    for a in Algorithm::ALL {
        assert_eq!(of(&h, a).len(), a.bytes());
        assert_eq!(Algorithm::parse(a.name()), Some(a));
    }
    assert_eq!(Algorithm::Pdq.bits(), 256);
    assert_eq!(hamming(&[0xFF, 0x00], &[0x0F, 0x01]), 5);
    assert_eq!(to_hex(&[0x0a, 0xff]), "0aff");
}

/// A picture resized, recompressed, brightened or blurred stays near itself;
/// another picture is far (half the bits, give or take).
#[test]
fn a_picture_stays_near_its_copies_and_far_from_others() {
    let original = scene(7, 640, 480);
    let h0 = all(&original, false);
    let smaller = image::imageops::resize(&original, 320, 240, FilterType::Triangle);
    let bigger = image::imageops::resize(&original, 1000, 750, FilterType::CatmullRom);
    let jpeg = jpeg_roundtrip(&original, 40);
    let brighter = RgbaImage::from_fn(640, 480, |x, y| {
        let p = original.get_pixel(x, y);
        Rgba([
            p[0].saturating_add(25),
            p[1].saturating_add(25),
            p[2].saturating_add(25),
            255,
        ])
    });
    let blurred = image::imageops::blur(&original, 2.0);
    for (name, copy) in [
        ("smaller", smaller),
        ("bigger", bigger),
        ("jpeg", jpeg),
        ("brighter", brighter),
        ("blurred", blurred),
    ] {
        for (a, d) in distances(&h0, &all(&copy, false)) {
            assert!(
                d <= a.default_threshold(),
                "{name}: {} at {d} (threshold {})",
                a.name(),
                a.default_threshold()
            );
        }
    }
    // Other pictures: far from it, a fifth of the bits at least.
    for seed in [11, 12, 13, 14, 15, 16] {
        let other = all(&scene(seed, 640, 480), false);
        for (a, d) in distances(&h0, &other) {
            let far = a.bits() as u32 / 5;
            assert!(d > far, "seed {seed}: {} only {d} away", a.name());
        }
    }
}

/// A mirrored or turned copy is far from the picture as it is, and is found
/// by the smallest distance over its orientations.
#[test]
fn orientations_find_mirrored_and_turned_copies() {
    let original = scene(21, 480, 480);
    let turned = image::imageops::rotate90(&original);
    let mirrored = image::imageops::flip_horizontal(&original);
    let stored = all(&original, true);
    assert_eq!(stored.hashes[0].1.len(), ORIENTATIONS);
    for (name, copy) in [("rotated", turned), ("mirrored", mirrored)] {
        let h = all(&copy, false);
        for a in Algorithm::ALL {
            let alone = hamming(of(&h, a), of(&stored, a));
            assert!(alone > a.bits() as u32 / 5, "{name} {}: {alone}", a.name());
            let variants = &stored.hashes.iter().find(|(x, _)| *x == a).unwrap().1;
            let best = variants
                .iter()
                .map(|v| hamming(v, of(&h, a)))
                .min()
                .unwrap();
            assert!(
                best <= a.default_threshold(),
                "{name} {}: best {best}",
                a.name()
            );
        }
    }
    // The eight orientations differ on a picture with no symmetry.
    let pdq = &stored
        .hashes
        .iter()
        .find(|(a, _)| *a == Algorithm::Pdq)
        .unwrap()
        .1;
    for i in 0..ORIENTATIONS {
        for j in i + 1..ORIENTATIONS {
            assert!(hamming(&pdq[i], &pdq[j]) > 40, "{i} and {j}");
        }
    }
}

/// PDQ against Meta's reference implementation (its C++ code, through the
/// `pdqhash` binding): pictures made by integer formulas that Python and Rust
/// compute alike, hashed there at their own resolution. Identical hashes and
/// qualities: the bit order, the filter and its windows, the decimation, the
/// DCT, the median. (Two pictures of 36 in a wider run differed by one tie of
/// 2 bits; pictures of any size agree to what the 16 megapixel limit allows.)
#[test]
fn pdq_gives_what_metas_reference_gives() {
    type Formula = fn(u64, u64) -> (u64, u64, u64);
    let cases: [(usize, usize, Formula, &str, u8); 4] = [
        (
            512,
            512,
            |x, y| (x * 5 + y * 3, (x * y) / 64, x ^ y),
            "133b233366338e67086238e2f1c7c3c7078e1f0efc1ee02e80fc13f8fff0fb00",
            100,
        ),
        (
            640,
            480,
            |x, y| (x * 3 + y * 7, (x * x + y * y) / 97, (x * y) / 13),
            "f80be0ff83ff0ff43f803e00f80fe07fc1ff83ff87f00fc01f801f001f003f00",
            100,
        ),
        (
            301,
            777,
            |x, y| ((x * 11) ^ (y * 5), x + y * 2, (x / 7) * (y / 5)),
            "70a3f106c383d556dffc0aa97eb4be29f034e0a9d0bc00a90eb43fa9fea4b429",
            100,
        ),
        (
            4000,
            3000,
            |x, y| ((x * 3 + y) / 17, (x * y) / 4001, (x ^ y) / 5),
            "5b6db24964c9cd9999993333c6339c6330e7e1c687861d1e740c4c7c0bf0ffe0",
            100,
        ),
    ];
    for (w, h, f, expected, quality) in cases {
        let mut rgba = Vec::with_capacity(w * h * 4);
        for y in 0..h as u64 {
            for x in 0..w as u64 {
                let (r, g, b) = f(x, y);
                rgba.extend([(r % 256) as u8, (g % 256) as u8, (b % 256) as u8, 255]);
            }
        }
        let base = Base::from_rgba8_pdq(w, h, &rgba, true).unwrap();
        let got = hash(&base, &[Algorithm::Pdq], false);
        let mine = to_hex(&got.hashes[0].1[0]);
        let want = parse_hex(expected);
        let d = hamming(&got.hashes[0].1[0], &want);
        assert!(
            d <= 2,
            "{w}x{h}: {d} bits from the reference ({mine} against {expected})"
        );
        assert_eq!(got.quality, quality, "{w}x{h}");
    }
}

fn parse_hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

/// The eight orientations against the reference's eight (its `compute_dihedral`:
/// the picture, three rotations, two mirrors, two diagonal mirrors) for the
/// 640 x 480 picture above: each of ours is the reference's, one to one -- the
/// order differs, the set does not.
#[test]
fn pdq_orientations_are_the_references_eight() {
    let reference = [
        "f80be0ff83ff0ff43f803e00f80fe07fc1ff83ff87f00fc01f801f001f003f00",
        "e3e07c7fc70071f01e1fe3c0383fc70170f08e0f71e08e1f61c09c3fe3c09c7f",
        "a55f0a55d6aaa55a6a5596aaad524ad594aa2b54d2a5ad6a4ad5b5aa4a55b4aa",
        "b6b596d59254db5a4b4a496a6d6a6dab25a524a524b524b534953695b69536d5",
        "f0021f0083fff00f1f00c3fff8071f80c1ff7e0187f0f03f1f00e0ff1f00c1ff",
        "a557f5aad6aa5aa54a556955ad52b52a94aad4abd2a55a954a554a554a554b55",
        "e3e0c380cf018e0f9e1f1c3f3c7f38ff78f871f071e071e0e3c073c0e3c0e3c0",
        "b6b5292a9a5524a54b5ab6956d6a925425addb5a24b5db4ab495c96ab695c92a",
    ];
    let (w, h) = (640usize, 480usize);
    let mut rgba = Vec::with_capacity(w * h * 4);
    for y in 0..h as u64 {
        for x in 0..w as u64 {
            rgba.extend([
                ((x * 3 + y * 7) % 256) as u8,
                (((x * x + y * y) / 97) % 256) as u8,
                (((x * y) / 13) % 256) as u8,
                255,
            ]);
        }
    }
    let base = Base::from_rgba8_pdq(w, h, &rgba, true).unwrap();
    let ours = &hash(&base, &[Algorithm::Pdq], true).hashes[0].1;
    let mut taken = [false; 8];
    for (o, v) in ours.iter().enumerate() {
        let (best, d) = reference
            .iter()
            .enumerate()
            .map(|(r, hex)| (r, hamming(v, &parse_hex(hex))))
            .min_by_key(|(_, d)| *d)
            .unwrap();
        assert!(
            d <= 2,
            "orientation {o}: {d} bits from the reference's {best}"
        );
        assert!(
            !taken[best],
            "orientation {o} and another are the reference's {best}"
        );
        taken[best] = true;
    }
}

/// Made at the picture's own resolution, PDQ stays close to what the 512 x 512
/// picture gives (so a hash from either finds the same copies), turned ones
/// included.
#[test]
fn pdq_at_the_pictures_own_resolution_stays_near_the_reduced_one() {
    let img = scene(41, 1000, 700);
    let (w, h) = (img.width() as usize, img.height() as usize);
    let own = Base::from_rgba8_pdq(w, h, img.as_raw(), true).unwrap();
    let reduced = Base::from_rgba8(w, h, img.as_raw()).unwrap();
    let a = hash(&own, &[Algorithm::Pdq], true);
    let b = hash(&reduced, &[Algorithm::Pdq], true);
    let (va, vb) = (&a.hashes[0].1, &b.hashes[0].1);
    for o in 0..ORIENTATIONS {
        assert!(hamming(&va[o], &vb[o]) <= 31, "orientation {o}");
    }
}

#[test]
fn quality_tells_a_flat_picture_from_a_busy_one() {
    let flat = RgbaImage::from_pixel(300, 300, Rgba([120, 130, 140, 255]));
    assert_eq!(all(&flat, false).quality, 0);
    assert!(all(&scene(3, 300, 300), false).quality > 30);
    // Noise: every pixel against its neighbours.
    let mut s = 12345u32;
    let noise = RgbaImage::from_fn(300, 300, |_, _| {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let v = (s >> 24) as u8;
        Rgba([v, v, v, 255])
    });
    assert!(all(&noise, false).quality > 50);
}

#[test]
fn transparency_is_laid_over_white() {
    let clear = RgbaImage::from_pixel(64, 64, Rgba([0, 0, 0, 0]));
    let white = RgbaImage::from_pixel(64, 64, Rgba([255, 255, 255, 255]));
    assert_eq!(all(&clear, false), all(&white, false));
}

#[test]
fn degenerate_pictures_do_not_panic() {
    assert!(Base::from_rgba8(0, 5, &[]).is_none());
    assert!(Base::from_rgba8(5, 5, &[0; 8]).is_none());
    for (w, h) in [(1, 1), (1, 7), (3, 1), (9, 2), (513, 3)] {
        let img = RgbaImage::from_fn(w, h, |x, y| Rgba([(x * 40) as u8, (y * 60) as u8, 9, 255]));
        let h = all(&img, true);
        assert_eq!(h.hashes.len(), 4);
    }
}

#[test]
fn the_closest_entry_is_found_within_the_threshold() {
    let entries: Vec<u8> = [[0xFFu8; 8], [0x00; 8], [0x0F; 8]].concat();
    let mut probe = [0x0F; 8];
    probe[0] = 0x1F; // one bit from the third entry
    let found = nearest(&entries, &[probe.to_vec()], 5).unwrap();
    assert_eq!((found.0, found.1, found.2), (2, 1, 0));
    assert!(nearest(&entries, &[vec![0xAA; 8]], 5).is_none());
    // Any of the orientations counts; the closest wins.
    let found = nearest(&entries, &[vec![0xAA; 8], vec![0x00; 8]], 3).unwrap();
    assert_eq!((found.0, found.1, found.2), (1, 0, 1));
    assert!(nearest(&[], &[vec![0; 8]], 64).is_none());
    assert!(nearest(&entries, &[], 64).is_none());
}

#[test]
fn files_are_sorted_into_images_and_recordings() {
    use source::{kind, Kind};
    assert_eq!(kind("a.JPG"), Some(Kind::Image));
    assert_eq!(kind("a.mp4"), Some(Kind::Video));
    assert_eq!(kind("a.pdf"), None);
    assert_eq!(kind("a.txt"), None);
    assert_eq!(kind("noextension"), None);
    assert_eq!(source::frame_positions(1), vec![500]);
    assert_eq!(source::frame_positions(3), vec![250, 500, 750]);
    assert_eq!(source::frame_positions(0), vec![500]);
    assert_eq!(
        source::frame_positions(99).len(),
        source::MAX_FRAMES as usize
    );
}

/// A `.ts` is TypeScript as often as a transport stream, and an empty file is
/// no recording: the media helper is asked only about what may be one.
#[test]
fn only_what_may_be_a_recording_is_given_to_the_media_helper() {
    let file = |bytes: Vec<u8>| -> Arc<dyn DataSource> { Arc::new(BytesSource::new(bytes)) };
    assert!(!source::may_be_a_recording(&file(Vec::new()), "a.mp4"));
    assert!(source::may_be_a_recording(&file(vec![1; 10]), "a.mp4"));
    let typescript = file(b"export interface Widget { id: string }\n".to_vec());
    assert!(!source::may_be_a_recording(&typescript, "widget.d.ts"));
    let mut stream = vec![0u8; 1000];
    stream[0] = 0x47;
    stream[188] = 0x47;
    assert!(source::may_be_a_recording(&file(stream), "clip.ts"));
    // A Blu-ray's packets: a time stamp, then the sync byte, every 192 bytes.
    let mut bluray = vec![0u8; 1000];
    bluray[4] = 0x47;
    bluray[196] = 0x47;
    assert!(source::may_be_a_recording(&file(bluray), "00001.m2ts"));
    // Any other extension is not doubted.
    assert!(source::may_be_a_recording(&file(vec![9; 10]), "film.mkv"));
}

#[test]
fn an_image_file_is_hashed_through_the_viewers() {
    let img = scene(5, 400, 300);
    let mut png = Cursor::new(Vec::new());
    img.write_to(&mut png, ImageFormat::Png).unwrap();
    let file: Arc<dyn DataSource> = Arc::new(BytesSource::new(png.into_inner()));
    let direct = all(&img, false);
    match source::image(&file, "a.png", 32, false) {
        source::Outcome::Made(v) => {
            assert_eq!(v.len(), 1);
            let via = hash(&v[0].1, &Algorithm::ALL, false);
            assert_eq!(via, direct);
        }
        _ => panic!("not hashed"),
    }
    assert!(matches!(
        source::image(&file, "a.png", 301, false),
        source::Outcome::TooSmall
    ));
    let text: Arc<dyn DataSource> = Arc::new(BytesSource::new(b"hello".to_vec()));
    assert!(matches!(
        source::image(&text, "a.txt", 32, false),
        source::Outcome::Unsupported
    ));
    let junk: Arc<dyn DataSource> = Arc::new(BytesSource::new(vec![0xFF; 100]));
    assert!(!matches!(
        source::image(&junk, "a.jpg", 32, false),
        source::Outcome::Made(_)
    ));
}

/// `FORENSICS_PDQ_DIR=<folder of PNG files>`: prints `<name> <PDQ hex> <quality>`
/// for each, to be set against Meta's reference implementation (the `pdqhash`
/// binding of its C++ code) -- see `docs/architecture-details.md`.
#[test]
#[ignore]
fn real_pdq_dump_for_the_reference() {
    let Ok(dir) = std::env::var("FORENSICS_PDQ_DIR") else {
        return;
    };
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "png"))
        .collect();
    names.sort();
    for path in names {
        let img = image::open(&path).unwrap().to_rgba8();
        let base = Base::from_rgba8_pdq(
            img.width() as usize,
            img.height() as usize,
            img.as_raw(),
            true,
        )
        .unwrap();
        let h = hash(&base, &[Algorithm::Pdq], true);
        let all: Vec<String> = h.hashes[0].1.iter().map(|v| to_hex(v)).collect();
        println!(
            "PDQ {} {} {} {}",
            path.file_name().unwrap().to_string_lossy(),
            all[0],
            h.quality,
            all.join(",")
        );
    }
}
