use std::io::Cursor;

use ::image::{DynamicImage, ImageBuffer, ImageFormat, Rgb, RgbImage};

use super::*;
use crate::datasource::{BackendKind, SourceMetadata};
use crate::viewer::ViewerRegistry;

struct MemorySource(Vec<u8>, SourceMetadata);

impl MemorySource {
    fn new(bytes: Vec<u8>) -> Self {
        let meta = SourceMetadata {
            display_name: "test".into(),
            backend_kind: BackendKind::LocalFile,
            origin_path: None,
            size: bytes.len() as u64,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        };
        Self(bytes, meta)
    }
}

impl DataSource for MemorySource {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - start);
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }
    fn metadata(&self) -> &SourceMetadata {
        &self.1
    }
}

/// A 64 x 48 gradient: every row differs, so a partial decode shows.
fn picture() -> RgbImage {
    ImageBuffer::from_fn(64, 48, |x, y| Rgb([(x * 4) as u8, (y * 5) as u8, 128]))
}

fn encode(format: ImageFormat) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());
    DynamicImage::ImageRgb8(picture())
        .write_to(&mut out, format)
        .unwrap();
    out.into_inner()
}

/// What the image viewer makes of `bytes` (nothing when it doesn't
/// recognize them -- the registry would hand them to another viewer).
fn render(bytes: Vec<u8>, name: &str) -> Result<Option<ViewerOutput>, ForensicsError> {
    render_page(bytes, name, 0)
}

fn render_page(
    bytes: Vec<u8>,
    name: &str,
    page: u32,
) -> Result<Option<ViewerOutput>, ForensicsError> {
    if !ImageViewer.accepts(&bytes, name) {
        return Ok(None);
    }
    let source: std::sync::Arc<dyn DataSource> = std::sync::Arc::new(MemorySource::new(bytes));
    ImageViewer.render(
        &source,
        name,
        &ViewOptions {
            page,
            encoding: None,
            ..Default::default()
        },
    )
}

/// The rendering, decoded back (it is always a PNG).
fn pixels(out: &ViewerOutput) -> RgbImage {
    ::image::load_from_memory_with_format(&out.data, ImageFormat::Png)
        .unwrap()
        .to_rgb8()
}

#[test]
fn every_bitmap_format_is_decoded_to_png() {
    for (format, name) in [
        (ImageFormat::Png, "a.png"),
        (ImageFormat::Jpeg, "a.jpg"),
        (ImageFormat::Gif, "a.gif"),
        (ImageFormat::Bmp, "a.bmp"),
        (ImageFormat::Tiff, "a.tif"),
        (ImageFormat::Tga, "a.tga"),
        (ImageFormat::WebP, "a.webp"),
        (ImageFormat::Ico, "a.ico"),
    ] {
        let out = render(encode(format), name).unwrap().unwrap();
        assert_eq!(out.mime_type, "image/png", "{name}");
        assert_eq!((out.width, out.height), (64, 48), "{name}");
        assert!(out.notes.is_empty(), "{name}: {:?}", out.notes);
    }
}

#[test]
fn the_content_decides_not_the_name() {
    let out = render(encode(ImageFormat::Png), "renamed.dat")
        .unwrap()
        .unwrap();
    assert_eq!((out.width, out.height), (64, 48));
    assert!(render(b"plain text".to_vec(), "notes.txt")
        .unwrap()
        .is_none());
}

/// A cursor is read as the icon it is.
#[test]
fn a_cursor_is_shown() {
    let mut cur = encode(ImageFormat::Ico);
    cur[2] = 2;
    let out = render(cur, "pointer.cur").unwrap().unwrap();
    assert_eq!((out.width, out.height), (64, 48));
}

/// A truncated PNG keeps the rows before the cut; the rest is blank.
#[test]
fn a_truncated_png_shows_its_first_rows() {
    let png = encode(ImageFormat::Png);
    let out = render(png[..png.len() * 2 / 3].to_vec(), "cut.png")
        .unwrap()
        .unwrap();
    assert!(out.notes.contains(&ViewerNote::Partial));
    let img = pixels(&out);
    assert_eq!(img.get_pixel(10, 0), picture().get_pixel(10, 0));
    assert_eq!(img.get_pixel(10, 47), &Rgb([0, 0, 0]));
}

/// A damaged checksum doesn't cost the picture.
#[test]
fn a_png_with_a_bad_crc_is_shown_whole() {
    let mut png = encode(ImageFormat::Png);
    let idat = png.windows(4).position(|w| w == b"IDAT").unwrap();
    let len = u32::from_be_bytes(png[idat - 4..idat].try_into().unwrap()) as usize;
    png[idat + 4 + len] ^= 0xFF; // first CRC byte
    let out = render(png, "crc.png").unwrap().unwrap();
    assert!(!out.notes.contains(&ViewerNote::Partial));
    assert_eq!(pixels(&out).get_pixel(10, 47), picture().get_pixel(10, 47));
}

/// Apple's own PNG (an iPhone application's pictures): no zlib wrapping, blue
/// first, colours multiplied by their opacity -- or a fourth byte that is none.
/// Cut anywhere, it never panics.
#[test]
fn apples_own_png_is_shown_in_its_colours() {
    use std::io::Write;
    let apple = |info: u8| {
        let mut data = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
        // A row without filter: an opaque pixel, then one of half its opacity.
        data.write_all(&[0, 30, 20, 10, 255, 15, 50, 100, 128])
            .unwrap();
        let mut file = b"\x89PNG\r\n\x1a\n".to_vec();
        for (kind, body) in [
            (b"CgBI", vec![0x50, 0, 0x20, info]),
            (b"IHDR", vec![0, 0, 0, 2, 0, 0, 0, 1, 8, 6, 0, 0, 0]),
            (b"IDAT", data.finish().unwrap()),
            (b"IEND", vec![]),
        ] {
            file.extend((body.len() as u32).to_be_bytes());
            file.extend(kind);
            file.extend(body);
            file.extend([0; 4]);
        }
        file
    };
    let shown = |file: Vec<u8>| {
        let out = render(file, "icon.png").unwrap().unwrap();
        assert!(out.notes.is_empty(), "{:?}", out.notes);
        let img = ::image::load_from_memory(&out.data).unwrap();
        img.into_rgba8().into_raw()
    };
    assert_eq!(shown(apple(2)), [10, 20, 30, 255, 199, 100, 30, 128]);
    assert_eq!(shown(apple(6)), [10, 20, 30, 255, 100, 50, 15, 255]);
    for n in 8..apple(2).len() {
        let _ = render(apple(2)[..n].to_vec(), "cut.png");
    }
}

/// Cut in its image data (a photo-sized picture: its tables are a tiny
/// part of it), the top is shown.
#[test]
fn a_truncated_jpeg_shows_what_was_decoded() {
    let big: RgbImage =
        ImageBuffer::from_fn(640, 480, |x, y| Rgb([(x / 3) as u8, (y / 2) as u8, 128]));
    let mut jpeg = Cursor::new(Vec::new());
    DynamicImage::ImageRgb8(big.clone())
        .write_to(&mut jpeg, ImageFormat::Jpeg)
        .unwrap();
    let jpeg = jpeg.into_inner();
    let out = render(jpeg[..jpeg.len() / 2].to_vec(), "cut.jpg")
        .unwrap()
        .unwrap();
    assert!(out.notes.contains(&ViewerNote::Partial));
    assert_eq!((out.width, out.height), (640, 480));
    let top = pixels(&out).get_pixel(300, 10).0;
    let want = big.get_pixel(300, 10).0;
    assert!(
        top.iter().zip(want).all(|(a, b)| a.abs_diff(b) < 12),
        "{top:?} vs {want:?}"
    );
}

/// The commonest damage, a cut file, comes out with its missing part black.
#[test]
fn a_truncated_bmp_is_padded() {
    let bmp = encode(ImageFormat::Bmp);
    let out = render(bmp[..bmp.len() / 2].to_vec(), "cut.bmp")
        .unwrap()
        .unwrap();
    assert!(out.notes.contains(&ViewerNote::Partial));
    assert_eq!((out.width, out.height), (64, 48));
}

/// A camera RAW: a TIFF structure whose picture isn't decoded here, with a
/// small and a large JPEG preview -- the large one is shown.
#[test]
fn a_raw_file_shows_its_largest_embedded_jpeg() {
    let small = {
        let mut out = Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(ImageBuffer::from_pixel(8, 6, Rgb([9, 9, 9])))
            .write_to(&mut out, ImageFormat::Jpeg)
            .unwrap();
        out.into_inner()
    };
    let mut raw = b"II*\0\x08\0\0\0".to_vec();
    raw.extend_from_slice(&[0x55; 300]);
    raw.extend_from_slice(&small);
    raw.extend_from_slice(&[0xAA; 100]);
    raw.extend_from_slice(&encode(ImageFormat::Jpeg));
    raw.extend_from_slice(&[0x11; 500]);
    let out = render(raw, "IMG_0001.CR2").unwrap().unwrap();
    assert_eq!((out.width, out.height), (64, 48));
    assert!(out
        .notes
        .contains(&ViewerNote::EmbeddedPreview { from: "raw" }));
}

/// A GIF whose LZW stream breaks halfway shows the rows before the break.
#[test]
fn a_gif_broken_in_its_stream_shows_what_came_before() {
    let mut gif = encode(ImageFormat::Gif);
    assert!(render(gif.clone(), "ok.gif")
        .unwrap()
        .unwrap()
        .notes
        .is_empty());
    // Past the headers, inside the image data: runs of 0xFF are no valid
    // LZW code sequence for the encoder's code size.
    let at = gif.len() * 2 / 3;
    for b in &mut gif[at..at + 12] {
        *b = 0xFF;
    }
    let out = render(gif, "broken.gif").unwrap().unwrap();
    assert!(out.notes.contains(&ViewerNote::Partial));
    assert_eq!(
        (out.width, out.height),
        (picture().width(), picture().height())
    );
}

/// A minimal PSD: RGB, 8 bits, its composite PackBits-compressed.
fn psd(width: u32, height: u32) -> Vec<u8> {
    let mut f = b"8BPS".to_vec();
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&3u16.to_be_bytes()); // channels
    f.extend_from_slice(&height.to_be_bytes());
    f.extend_from_slice(&width.to_be_bytes());
    f.extend_from_slice(&8u16.to_be_bytes());
    f.extend_from_slice(&3u16.to_be_bytes()); // RGB
    f.extend_from_slice(&0u32.to_be_bytes()); // color mode data
    f.extend_from_slice(&0u32.to_be_bytes()); // resources
    f.extend_from_slice(&0u32.to_be_bytes()); // layers
    f.extend_from_slice(&1u16.to_be_bytes()); // RLE
                                              // Each row: one repeat run of the channel's value (row-dependent).
    let row = |c: u32, y: u32| vec![(1 - width as i32) as i8 as u8, (c * 80 + y) as u8];
    for _ in 0..3 * height {
        f.extend_from_slice(&2u16.to_be_bytes());
    }
    for c in 0..3 {
        for y in 0..height {
            f.extend_from_slice(&row(c, y));
        }
    }
    f
}

/// A minimal PFI: a 2 x 2 thumbnail (raw), then a "Preview" layer, raw or
/// zlib-compressed with rows padded to four bytes.
fn pfi(width: u32, height: u32, compressed: bool) -> Vec<u8> {
    use std::io::Write;
    let le = |v: u32| v.to_le_bytes();
    // Stored blue first.
    let rgb = |x: u32, y: u32| [7, y as u8 * 20, x as u8 * 10];
    let mut f = b"PhotoFiltre Image".to_vec();
    f.push(3);
    f.extend_from_slice(&le(width));
    f.extend_from_slice(&le(height));
    f.resize(293, 0);
    // Thumbnail block: flag, length, name, raw, 2 x 2, pixels, layer count.
    let thumb: Vec<u8> = (0..2)
        .flat_map(|y| (0..2).flat_map(move |x| [x as u8 + 1, y as u8 + 1, 9]))
        .collect();
    let mut block = b"Thumbnail".to_vec();
    block.extend_from_slice(&le(0));
    block.extend_from_slice(&le(2));
    block.extend_from_slice(&le(2));
    block.extend_from_slice(&thumb);
    block.extend_from_slice(&le(1));
    f.push(1);
    f.extend_from_slice(&le(block.len() as u32));
    f.extend_from_slice(&block);
    // The layer.
    f.extend_from_slice(&le(7));
    f.extend_from_slice(b"Preview");
    let mut record = [0u8; 46];
    record[35] = 100;
    record[37] = compressed as u8;
    record[38..42].copy_from_slice(&le(width));
    record[42..46].copy_from_slice(&le(height));
    f.extend_from_slice(&record);
    let stride = if compressed {
        (width * 3 + 3) & !3
    } else {
        width * 3
    };
    let mut pixels = Vec::new();
    for y in 0..height {
        for x in 0..width {
            pixels.extend_from_slice(&rgb(x, y));
        }
        pixels.resize(((y + 1) * stride) as usize, 0);
    }
    if compressed {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&pixels).unwrap();
        let z = z.finish().unwrap();
        f.extend_from_slice(&le(z.len() as u32));
        f.extend_from_slice(&z);
    } else {
        f.extend_from_slice(&pixels);
    }
    f.extend_from_slice(&[0; 64]);
    f
}

#[test]
fn a_photofiltre_image_is_decoded() {
    // 5 wide: compressed rows are padded (15 -> 16 bytes).
    for compressed in [false, true] {
        let out = render(pfi(5, 3, compressed), "a.pfi").unwrap().unwrap();
        assert_eq!((out.width, out.height), (5, 3));
        assert_eq!(pixels(&out).get_pixel(4, 2), &Rgb([40, 40, 7]));
        assert_eq!(pixels(&out).get_pixel(0, 1), &Rgb([0, 20, 7]));
    }
    // Cut inside the layer's pixels: shown, said partial.
    let full = pfi(5, 3, false);
    let out = render(full[..full.len() - 64 - 5].to_vec(), "cut.pfi")
        .unwrap()
        .unwrap();
    assert!(out.notes.contains(&ViewerNote::Partial));
    // Cut before the layer: the thumbnail, said so.
    let at = full.len() - 64 - 45 - 46 - 7 - 4;
    let out = render(full[..at].to_vec(), "thumb.pfi").unwrap().unwrap();
    assert_eq!((out.width, out.height), (2, 2));
    assert!(out
        .notes
        .contains(&ViewerNote::EmbeddedPreview { from: "pfi" }));
}

/// The twelve real PhotoFiltre files the format was read from
/// (`FORENSICS_PFI_DIR`): each shows its whole picture, not a thumbnail.
#[test]
#[ignore = "needs real .pfi files"]
fn real_photofiltre_files_are_decoded() {
    let Ok(dir) = std::env::var("FORENSICS_PFI_DIR") else {
        return;
    };
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.to_lowercase().ends_with(".pfi") {
            continue;
        }
        let out = render(std::fs::read(e.path()).unwrap(), &name)
            .unwrap()
            .unwrap();
        println!("{name}: {}x{} {:?}", out.width, out.height, out.notes);
        assert!(out.notes.is_empty(), "{name}: {:?}", out.notes);
        n += 1;
    }
    assert!(n > 0);
}

#[test]
fn a_photoshop_composite_is_decoded() {
    let out = render(psd(10, 4), "art.psd").unwrap().unwrap();
    assert_eq!((out.width, out.height), (10, 4));
    assert_eq!(pixels(&out).get_pixel(5, 2), &Rgb([2, 82, 162]));
    // Cut in its blue plane: red and green whole, blue partly.
    let full = psd(10, 4);
    let out = render(full[..full.len() - 3].to_vec(), "cut.psd")
        .unwrap()
        .unwrap();
    assert!(out.notes.contains(&ViewerNote::Partial));
    assert_eq!(pixels(&out).get_pixel(5, 0), &Rgb([0, 80, 160]));
}

#[test]
fn an_illustrator_file_shows_its_xmp_thumbnail() {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(encode(ImageFormat::Jpeg));
    // Wrapped the way Illustrator writes it.
    let wrapped = b64
        .as_bytes()
        .chunks(76)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("&#xA;");
    let ai = format!(
        "%PDF-1.6\n<x:xmpmeta><xmpGImg:width>64</xmpGImg:width>\
         <xmpGImg:image>{wrapped}</xmpGImg:image></x:xmpmeta>\n%%EOF"
    );
    let out = render(ai.into_bytes(), "logo.ai").unwrap().unwrap();
    assert_eq!((out.width, out.height), (64, 48));
    assert!(out.notes.contains(&ViewerNote::EmbeddedPreview {
        from: "illustrator"
    }));
}

#[test]
fn an_eps_shows_its_tiff_preview() {
    let tiff = encode(ImageFormat::Tiff);
    let ps = b"%!PS-Adobe-3.0 EPSF-3.0\n%%EOF\n";
    let mut eps = b"\xC5\xD0\xD3\xC6".to_vec();
    let ps_at = 30u32;
    let tiff_at = ps_at + ps.len() as u32;
    for v in [ps_at, ps.len() as u32, 0, 0, tiff_at, tiff.len() as u32] {
        eps.extend_from_slice(&v.to_le_bytes());
    }
    eps.extend_from_slice(&[0xFF, 0xFF]); // checksum
    eps.extend_from_slice(ps);
    eps.extend_from_slice(&tiff);
    let out = render(eps, "figure.eps").unwrap().unwrap();
    assert_eq!((out.width, out.height), (64, 48));
    assert!(out
        .notes
        .contains(&ViewerNote::EmbeddedPreview { from: "eps" }));
}

#[test]
fn an_svg_is_rendered_without_reaching_outside() {
    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg"
        xmlns:xlink="http://www.w3.org/1999/xlink" width="20" height="10">
        <rect width="20" height="10" fill="#ff0000"/>
        <image xlink:href="/etc/passwd" width="5" height="5"/>
    </svg>"##;
    let out = render(svg.to_vec(), "shape.svg").unwrap().unwrap();
    // Drawn larger (vector), same proportions.
    assert_eq!((out.width, out.height), (512, 256));
    let img = ::image::load_from_memory(&out.data).unwrap().to_rgba8();
    assert_eq!(img.get_pixel(5, 5).0, [255, 0, 0, 255]);
}

#[test]
fn heif_without_a_preview_is_refused_cleanly() {
    let mut heic = vec![0, 0, 0, 0x18];
    heic.extend_from_slice(b"ftypheic\0\0\0\0mif1heic");
    heic.extend_from_slice(&[0x42; 1000]);
    assert!(matches!(
        render(heic, "IMG_0002.HEIC"),
        Err(ForensicsError::Viewer(_))
    ));
}

/// Damage anywhere, in every format: an error or a picture, never a panic
/// (the registry would turn one into an error -- called directly here, so
/// a panic fails the test).
#[test]
fn damaged_files_never_panic() {
    let mut seed = 0x1234_5678_u64;
    let mut next = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    let mut cur = encode(ImageFormat::Ico);
    cur[2] = 2;
    let samples = [
        (encode(ImageFormat::Png), "a.png"),
        (encode(ImageFormat::Jpeg), "a.jpg"),
        (encode(ImageFormat::Gif), "a.gif"),
        (encode(ImageFormat::Bmp), "a.bmp"),
        (encode(ImageFormat::Tiff), "a.tif"),
        (encode(ImageFormat::Tga), "a.tga"),
        (encode(ImageFormat::WebP), "a.webp"),
        (encode(ImageFormat::Ico), "a.ico"),
        (cur, "a.cur"),
        (psd(10, 4), "a.psd"),
        (pfi(5, 3, false), "a.pfi"),
        (pfi(5, 3, true), "a.pfi"),
    ];
    for (bytes, name) in &samples {
        for round in 0..200 {
            let mut damaged = bytes.clone();
            match round % 3 {
                0 => damaged.truncate(next() % bytes.len()),
                1 => {
                    for _ in 0..1 + next() % 8 {
                        let at = next() % damaged.len();
                        damaged[at] = next() as u8;
                    }
                }
                _ => {
                    let at = next() % damaged.len();
                    damaged[at..].fill(0xFF);
                }
            }
            if let Some(format) = format_of(&damaged, name) {
                if format != Format::Svg {
                    let _ = decode(format, &damaged, name, &mut Vec::new(), 0, &mut 1);
                }
            }
        }
    }
}

/// Every file of `FORENSICS_VIEWER_PROBE` (a folder, recursively) through
/// the viewer: what it made of each, and no panic. A manual check against
/// real pictures -- `cargo test -p forensics-core viewer_probe -- --ignored --nocapture`.
#[test]
#[ignore]
fn viewer_probe() {
    let Ok(dir) = std::env::var("FORENSICS_VIEWER_PROBE") else {
        return;
    };
    let registry = ViewerRegistry::with_defaults();
    let mut stack = vec![std::path::PathBuf::from(dir)];
    while let Some(path) = stack.pop() {
        if path.is_dir() {
            if let Ok(read) = std::fs::read_dir(&path) {
                stack.extend(read.flatten().map(|e| e.path()));
            }
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let started = std::time::Instant::now();
        let source: std::sync::Arc<dyn DataSource> = std::sync::Arc::new(MemorySource::new(bytes));
        let result = registry.render(&source, &name, &ViewOptions::default());
        let ms = started.elapsed().as_millis();
        if let (Ok(Some(o)), Ok(out)) = (&result, std::env::var("FORENSICS_VIEWER_PROBE_OUT")) {
            let _ = std::fs::write(
                std::path::Path::new(&out).join(format!("{name}.png")),
                &o.data,
            );
        }
        match result {
            Ok(Some(o)) => println!(
                "OK   {name}: {}x{} (orig {}x{}) {:?} {ms} ms",
                o.width, o.height, o.original_width, o.original_height, o.notes
            ),
            Ok(None) => {}
            Err(e) => println!("ERR  {name}: {e} {ms} ms"),
        }
    }
}

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/avif/").to_string() + name)
        .unwrap()
}

/// Real AVIF files (SVT-AV1 via ffmpeg, 8 and 10 bits) decode to what
/// dav1d itself gives (ffmpeg's reference decode, `*.ref.png`), within
/// rounding of the color conversion.
#[test]
fn avif_matches_the_reference_decoder() {
    for name in ["basic", "tenbit"] {
        let out = render(testdata(&format!("{name}.avif")), "photo.avif")
            .unwrap()
            .unwrap();
        assert_eq!((out.width, out.height), (160, 120), "{name}");
        assert!(out.notes.is_empty(), "{name}: {:?}", out.notes);
        let got = pixels(&out);
        let want = ::image::load_from_memory(&testdata(&format!("{name}.ref.png")))
            .unwrap()
            .to_rgb8();
        // Mean difference: ffmpeg's own conversion interpolates the chroma
        // of a 10-bit picture where this one takes the nearest sample --
        // only the sharp color edges of the test pattern differ.
        let diffs: Vec<u32> = got
            .pixels()
            .zip(want.pixels())
            .flat_map(|(a, b)| {
                a.0.into_iter()
                    .zip(b.0)
                    .map(|(x, y)| u32::from(x.abs_diff(y)))
            })
            .collect();
        let mean = diffs.iter().sum::<u32>() as f64 / diffs.len() as f64;
        let close = diffs.iter().filter(|&&d| d <= 6).count() as f64 / diffs.len() as f64;
        assert!(
            mean < 2.0 && close > 0.97,
            "{name}: mean {mean:.2}, within 6: {close:.3}"
        );
    }
}

// --- HEIF container features, built around a real AV1 stream ---------------

fn bx(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut b = ((body.len() + 8) as u32).to_be_bytes().to_vec();
    b.extend_from_slice(kind);
    b.extend_from_slice(body);
    b
}

fn full(kind: &[u8; 4], version: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![version, 0, 0, 0];
    b.extend_from_slice(body);
    bx(kind, &b)
}

/// The AV1 stream and `av1C` box of `basic.avif` (160 x 120).
fn real_av1() -> (Vec<u8>, Vec<u8>) {
    let file = testdata("basic.avif");
    let h = heif::Heif::parse(&file).unwrap();
    let data = h.data(&file, h.primary).unwrap();
    let config = h
        .props(h.primary)
        .find_map(|p| match p {
            heif::Property::Av1Config(c) => Some(c.clone()),
            _ => None,
        })
        .unwrap();
    let mut av1c = vec![0x81, 0x00, 0x0C, 0x00];
    av1c.extend_from_slice(&config);
    (data, bx(b"av1C", &av1c))
}

struct Built {
    items: Vec<(u16, [u8; 4], Vec<u8>)>,
    properties: Vec<Vec<u8>>,
    /// Item, then its 1-based property indexes.
    associations: Vec<(u16, Vec<u8>)>,
    references: Vec<([u8; 4], u16, Vec<u16>)>,
    primary: u16,
}

impl Built {
    fn file(&self) -> Vec<u8> {
        let meta = |mdat_at: u32| {
            let mut iinf = (self.items.len() as u16).to_be_bytes().to_vec();
            for (id, kind, _) in &self.items {
                let mut e = id.to_be_bytes().to_vec();
                e.extend_from_slice(&[0, 0]);
                e.extend_from_slice(kind);
                e.push(0);
                iinf.extend(full(b"infe", 2, &e));
            }
            let mut iloc = vec![0x44, 0x00]; // 4-byte offsets and lengths
            iloc.extend((self.items.len() as u16).to_be_bytes());
            let mut at = mdat_at;
            for (id, _, data) in &self.items {
                iloc.extend(id.to_be_bytes());
                iloc.extend([0, 0, 0, 1]); // data reference, one extent
                iloc.extend(at.to_be_bytes());
                iloc.extend((data.len() as u32).to_be_bytes());
                at += data.len() as u32;
            }
            let mut iref = Vec::new();
            for (kind, from, to) in &self.references {
                let mut r = from.to_be_bytes().to_vec();
                r.extend((to.len() as u16).to_be_bytes());
                for t in to {
                    r.extend(t.to_be_bytes());
                }
                iref.extend(bx(kind, &r));
            }
            let mut ipma = (self.associations.len() as u32).to_be_bytes().to_vec();
            for (id, props) in &self.associations {
                ipma.extend(id.to_be_bytes());
                ipma.push(props.len() as u8);
                ipma.extend(props);
            }
            let mut iprp = bx(b"ipco", &self.properties.concat());
            iprp.extend(full(b"ipma", 0, &ipma));
            let mut body = full(b"hdlr", 0, b"\0\0\0\0pict\0\0\0\0\0\0\0\0\0\0\0\0\0");
            body.extend(full(b"pitm", 0, &self.primary.to_be_bytes()));
            body.extend(full(b"iinf", 0, &iinf));
            body.extend(full(b"iloc", 0, &iloc));
            body.extend(full(b"iref", 0, &iref));
            body.extend(bx(b"iprp", &iprp));
            full(b"meta", 0, &body)
        };
        let ftyp = bx(b"ftyp", b"avif\0\0\0\0avifmif1");
        let len = ftyp.len() + meta(0).len() + 8;
        let mut file = ftyp;
        file.extend(meta(len as u32));
        let data: Vec<u8> = self.items.iter().flat_map(|(_, _, d)| d.clone()).collect();
        file.extend(bx(b"mdat", &data));
        file
    }
}

/// A 2 x 1 grid of 160 x 120 tiles: `tiles` are the two tiles' data.
fn grid(tiles: [Vec<u8>; 2]) -> Vec<u8> {
    let (_, av1c) = real_av1();
    let [a, b] = tiles;
    Built {
        items: vec![
            (1, *b"grid", vec![0, 0, 0, 1, 1, 64, 0, 120]),
            (2, *b"av01", a),
            (3, *b"av01", b),
        ],
        properties: vec![av1c],
        associations: vec![(2, vec![0x81]), (3, vec![0x81])],
        references: vec![(*b"dimg", 1, vec![2, 3])],
        primary: 1,
    }
    .file()
}

#[test]
fn a_heif_grid_is_assembled_from_its_tiles() {
    let (av1, _) = real_av1();
    let out = render(grid([av1.clone(), av1]), "grid.avif")
        .unwrap()
        .unwrap();
    assert_eq!((out.width, out.height), (320, 120));
    assert!(out.notes.is_empty(), "{:?}", out.notes);
    let img = pixels(&out);
    assert_eq!(img.get_pixel(30, 60), img.get_pixel(190, 60));
}

/// A damaged tile is left black; the others are shown.
#[test]
fn a_damaged_heif_tile_costs_only_itself() {
    let (av1, _) = real_av1();
    let out = render(grid([av1, vec![0x42; 300]]), "grid.avif")
        .unwrap()
        .unwrap();
    assert!(out.notes.contains(&ViewerNote::Partial));
    let img = pixels(&out);
    assert_ne!(img.get_pixel(30, 60), &Rgb([0, 0, 0]));
    assert_eq!(img.get_pixel(250, 60), &Rgb([0, 0, 0]));
}

#[test]
fn heif_alpha_and_rotation_are_applied() {
    let (av1, av1c) = real_av1();
    let alpha_type = {
        let mut b = vec![0, 0, 0, 0];
        b.extend_from_slice(b"urn:mpeg:mpegB:cicp:systems:auxiliary:alpha\0");
        bx(b"auxC", &b)
    };
    let file = Built {
        items: vec![(1, *b"av01", av1.clone()), (2, *b"av01", av1)],
        properties: vec![av1c, alpha_type, bx(b"irot", &[1])],
        associations: vec![(1, vec![0x81, 0x83]), (2, vec![0x81, 0x82])],
        references: vec![(*b"auxl", 2, vec![1])],
        primary: 1,
    }
    .file();
    let out = render(file, "rotated.avif").unwrap().unwrap();
    // A quarter turn counter-clockwise: 120 x 160.
    assert_eq!((out.width, out.height), (120, 160));
    let rgba = ::image::load_from_memory(&out.data).unwrap();
    assert!(rgba.color().has_alpha());
}

/// Random damage to a real AVIF: an error or a picture, never a panic --
/// through the registry, as the app calls it.
#[test]
fn damaged_avif_never_takes_the_app_down() {
    let file = testdata("basic.avif");
    let mut seed = 0x9E37_79B9_u64;
    for round in 0..300 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let r = (seed >> 33) as usize;
        let mut damaged = file.clone();
        if round % 2 == 0 {
            damaged.truncate(r % file.len());
        } else {
            for k in 0..1 + r % 6 {
                let at = (r / (k + 1)) % damaged.len();
                damaged[at] ^= (r >> k) as u8 | 1;
            }
        }
        let _ = render(damaged, "photo.avif");
    }
}

/// A real HEIC against the platform's own decoding (`FORENSICS_HEIC` =
/// the file, `FORENSICS_HEIC_PNG` = macOS `sips -s format png` of it):
/// mean difference per channel, for the color conversion.
#[test]
#[ignore]
fn heic_matches_the_platform() {
    let (Ok(heic), Ok(png)) = (
        std::env::var("FORENSICS_HEIC"),
        std::env::var("FORENSICS_HEIC_PNG"),
    ) else {
        return;
    };
    let out = render(std::fs::read(heic).unwrap(), "photo.heic")
        .unwrap()
        .unwrap();
    let got = pixels(&out);
    let want = ::image::open(png).unwrap().to_rgb8();
    assert_eq!(got.dimensions(), want.dimensions());
    let (mut sum, mut worst) = (0u64, 0u8);
    for (a, b) in got.pixels().zip(want.pixels()) {
        for (x, y) in a.0.into_iter().zip(b.0) {
            let d = x.abs_diff(y);
            sum += u64::from(d);
            worst = worst.max(d);
        }
    }
    let mean = sum as f64 / (got.len() as f64);
    println!(
        "mean {mean:.3}, worst {worst}, at (100,100) got {:?} want {:?}",
        got.get_pixel(100, 100),
        want.get_pixel(100, 100)
    );
    assert!(mean < 2.0);
}

/// A HEIC written by macOS: its HEVC picture decodes exactly as ffmpeg
/// does, conformance window cropped (558 x 700).
#[test]
fn an_apple_heic_decodes_exactly() {
    let file = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/hevc/apple.heic"
    ))
    .unwrap();
    let h = heif::Heif::parse(&file).unwrap();
    let data = h.data(&file, h.primary).unwrap();
    let props: Vec<heif::Property> = h.props(h.primary).cloned().collect();
    let yuv = decode_coded(&h.items[&h.primary].kind, &data, &props).unwrap();
    assert_eq!((yuv.width, yuv.height), (558, 700));
    let raw: Vec<u8> = yuv.planes.iter().flatten().map(|&s| s as u8).collect();
    use md5::{Digest, Md5};
    let got: String = Md5::digest(&raw)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let want = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/hevc/apple.yuv.md5"
    ))
    .unwrap();
    assert_eq!(got, want.trim());
    // And through the viewer, as a picture.
    let out = render(file, "IMG_0001.HEIC").unwrap().unwrap();
    assert_eq!((out.width, out.height), (558, 700));
}

#[test]
fn an_animated_gif_is_shown_as_an_animation() {
    use ::image::codecs::gif::GifEncoder;
    use ::image::{Delay, Frame, RgbaImage};
    let mut gif = Vec::new();
    {
        let mut encoder = GifEncoder::new(&mut gif);
        for shade in [0u8, 255] {
            let frame = Frame::from_parts(
                RgbaImage::from_pixel(4, 3, ::image::Rgba([shade, 0, 0, 255])),
                0,
                0,
                Delay::from_numer_denom_ms(200, 1),
            );
            encoder.encode_frame(frame).unwrap();
        }
    }
    let out = animated::render(&gif, &[]).expect("two frames");
    assert_eq!((out.width, out.height), (4, 3));
    assert!(out
        .notes
        .iter()
        .any(|n| matches!(n, ViewerNote::Animated { count: 2 })));
    // The animation control chunk is there, and the PNG still reads.
    assert!(out.data.windows(4).any(|w| w == b"acTL"));
    ::image::load_from_memory_with_format(&out.data, ImageFormat::Png).unwrap();
    // One frame: the usual still rendering.
    let mut still = Vec::new();
    GifEncoder::new(&mut still)
        .encode_frame(Frame::new(RgbaImage::new(4, 3)))
        .unwrap();
    assert!(animated::render(&still, &[]).is_none());
    // Damage never panics.
    for cut in [0, 6, 20, gif.len() / 2, gif.len() - 1] {
        let _ = animated::render(&gif[..cut], &[]);
    }
}

/// `FORENSICS_VIEW_FILE=<image.E01>|<path>`: the viewer on a file read from
/// the volume itself (a bare volume, as the app opens it), not from memory.
#[test]
#[ignore]
fn real_view_a_file_of_an_image() {
    use crate::datasource::ewf_image::EwfDataSource;
    let Ok(spec) = std::env::var("FORENSICS_VIEW_FILE") else {
        return;
    };
    let p: Vec<&str> = spec.split('|').collect();
    let image: std::sync::Arc<dyn DataSource> =
        std::sync::Arc::new(EwfDataSource::open(std::path::Path::new(p[0])).unwrap());
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(image)
        .unwrap()
        .expect("a filesystem");
    let file: std::sync::Arc<dyn DataSource> = std::sync::Arc::from(fs.open_file(p[1]).unwrap());
    let name = p[1].rsplit('/').next().unwrap();
    let started = std::time::Instant::now();
    let out = ViewerRegistry::with_defaults()
        .render(&file, name, &ViewOptions::default())
        .map(|o| o.map(|o| (o.width, o.height, o.notes)));
    println!("{name}: {out:?} in {:?}", started.elapsed());
}

/// Share (per mille) of a picture's 16 x 16 blocks that are entirely black,
/// when its four corners are light -- a picture a decoder lost (a black
/// silhouette on a white page); `None` for a dark page (a poster on black) or
/// when almost nothing is black.
pub(crate) fn black_blobs(img: &::image::GrayImage) -> Option<usize> {
    let (w, h) = img.dimensions();
    if w < 64 || h < 64 {
        return None;
    }
    let corner = |x0: u32, y0: u32| {
        (0..32).all(|dy| (0..32).all(|dx| img.get_pixel(x0 + dx, y0 + dy).0[0] > 200))
    };
    if !(corner(0, 0) && corner(w - 32, 0) && corner(0, h - 32) && corner(w - 32, h - 32)) {
        return None;
    }
    let (mut black, mut total) = (0usize, 0usize);
    for by in 0..h / 16 {
        for bx in 0..w / 16 {
            total += 1;
            if (0..16)
                .all(|dy| (0..16).all(|dx| img.get_pixel(bx * 16 + dx, by * 16 + dy).0[0] < 12))
            {
                black += 1;
            }
        }
    }
    let share = black * 1000 / total.max(1);
    (share >= 30).then_some(share)
}

/// `FORENSICS_SWEEP_E01=<image>` and `FORENSICS_SWEEP_LIST=<paths, one a
/// line>`: every file through the viewer, as the app opens it. Prints the
/// errors, the slow ones (5 s) and the pictures that are mostly black (a
/// decoder that lost an image), grouped by extension at the end; the PNG of
/// each black one goes to `FORENSICS_SWEEP_OUT` when set.
#[test]
#[ignore]
fn real_case_viewer_sweep() {
    use crate::datasource::ewf_image::EwfDataSource;
    let (Ok(image), Ok(list)) = (
        std::env::var("FORENSICS_SWEEP_E01"),
        std::env::var("FORENSICS_SWEEP_LIST"),
    ) else {
        return;
    };
    let out_dir = std::env::var("FORENSICS_SWEEP_OUT").ok();
    let mut source: std::sync::Arc<dyn DataSource> =
        std::sync::Arc::new(EwfDataSource::open(std::path::Path::new(&image)).unwrap());
    // `FORENSICS_SWEEP_OFFSET`: the volume's offset in the image.
    if let Some(offset) = std::env::var("FORENSICS_SWEEP_OFFSET")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        source = std::sync::Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            source.clone(),
            offset,
            source.len() - offset,
            "p".into(),
        ));
    }
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .expect("a filesystem");
    let registry = ViewerRegistry::with_defaults();
    let mut tally: std::collections::BTreeMap<String, (usize, usize, usize, usize)> =
        Default::default();
    let mut errors: std::collections::BTreeMap<String, (usize, String)> = Default::default();
    let paths = std::fs::read_to_string(list).unwrap();
    let mut flagged = 0usize;
    for path in paths.lines() {
        let ext = path
            .rsplit_once('.')
            .map_or("", |(_, e)| e)
            .to_ascii_lowercase();
        let t = tally.entry(ext.clone()).or_default();
        t.0 += 1;
        let Ok(file) = fs.open_file(path) else {
            continue;
        };
        let file: std::sync::Arc<dyn DataSource> = std::sync::Arc::from(file);
        let name = path.rsplit('/').next().unwrap_or(path);
        let started = std::time::Instant::now();
        let result = registry.render(&file, name, &ViewOptions::default());
        let took = started.elapsed();
        if took.as_secs() >= 5 {
            println!("SLOW {took:?} :: {path}");
            t.3 += 1;
        }
        match result {
            Err(e) => {
                let msg: String = e.to_string().chars().take(100).collect();
                println!("ERR {msg} :: {path}");
                t.1 += 1;
                errors
                    .entry(format!("{ext}: {msg}"))
                    .or_insert((0, path.into()))
                    .0 += 1;
            }
            Ok(Some(o)) if !o.data.is_empty() && o.width > 0 => {
                if let Ok(img) = ::image::load_from_memory(&o.data) {
                    let luma = img.to_luma8();
                    let dark = luma.pixels().filter(|p| p.0[0] < 24).count();
                    let share = dark * 100 / luma.pixels().len().max(1);
                    if let Some(blob) = black_blobs(&luma) {
                        println!("BLOB {blob} per mille (dark {share} %) :: {path}");
                        t.2 += 1;
                        if let (Some(dir), true) = (&out_dir, flagged < 200) {
                            flagged += 1;
                            let _ = std::fs::write(
                                std::path::Path::new(dir).join(format!("{flagged:03}-{name}.png")),
                                &o.data,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }
    println!("--- by extension: files, errors, dark, slow");
    for (e, (n, err, dark, slow)) in &tally {
        println!("{e:6} {n:5} {err:4} {dark:4} {slow:3}");
    }
    println!("--- distinct errors");
    for (e, (n, example)) in &errors {
        println!("{n:4} {e}\n       e.g. {example}");
    }
}

#[test]
fn black_blobs_are_told_from_black_pages() {
    use ::image::{GrayImage, Luma};
    let mut page = GrayImage::from_pixel(400, 400, Luma([255]));
    assert_eq!(black_blobs(&page), None);
    for y in 100..300 {
        for x in 100..300 {
            page.put_pixel(x, y, Luma([0]));
        }
    }
    assert!(black_blobs(&page).unwrap() > 150);
    // A poster on black has dark corners: not a lost picture.
    assert_eq!(
        black_blobs(&GrayImage::from_pixel(400, 400, Luma([0]))),
        None
    );
}
