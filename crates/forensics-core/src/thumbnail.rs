//! Miniatures for the browser's thumbnail view: a small JPEG standing for a
//! file -- an image, a PDF's first page, a video's frame, an audio file's
//! cover -- made from what the viewers draw (`ViewerRegistry::picture`),
//! never from the platform's decoders. A recording in a container the viewers
//! do not read (WMV, FLV, MPEG...) is given to the media helper (FFmpeg,
//! sandboxed) when the application has one. Anything else, or a file the
//! viewers cannot draw, has no miniature (the view shows a standard icon).

use std::io::Cursor;
use std::sync::Arc;

use image::codecs::jpeg::JpegEncoder;
use image::{imageops::FilterType, ExtendedColorType};

use crate::datasource::DataSource;
use crate::viewer::ViewerRegistry;

/// The longer side of a miniature, in pixels.
pub const SIDE: u32 = 256;
/// A picture larger than this (pixels) is not decoded for a miniature.
const MAX_PIXELS: u64 = 120_000_000;

pub struct Thumbnail {
    pub width: u32,
    pub height: u32,
    pub jpeg: Vec<u8>,
}

pub enum Outcome {
    Made(Thumbnail),
    /// Nothing to draw: not a picture, a document, a text.
    Unsupported,
    /// A picture the viewers could not decode (damaged).
    Failed(String),
}

/// Whether a file named `name` is worth asking for a miniature, from its
/// extension alone (a treatment's choice of files; the view itself asks for
/// whatever it shows).
pub fn probably_picture(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some(
            "jpg"
                | "jpeg"
                | "jpe"
                | "jfif"
                | "png"
                | "gif"
                | "bmp"
                | "ico"
                | "icns"
                | "tif"
                | "tiff"
                | "webp"
                | "heic"
                | "heif"
                | "avif"
                | "svg"
                | "wmf"
                | "emf"
                | "tga"
                | "psd"
                | "pfi"
                | "pdf"
                | "eps"
                | "ai"
                | "cr2"
                | "cr3"
                | "nef"
                | "arw"
                | "dng"
                | "orf"
                | "rw2"
                | "raf"
                | "mp4"
                | "m4v"
                | "mov"
                | "qt"
                | "avi"
                | "mkv"
                | "webm"
                | "3gp"
                | "mpg"
                | "mpeg"
                | "wmv"
                | "flv"
                | "asf"
                | "f4v"
                | "ts"
                | "m2ts"
                | "mts"
                | "vob"
                | "dav"
                | "rm"
                | "rmvb"
                | "ogv"
                | "divx"
                | "mp3"
                | "m4a"
                | "flac"
                | "ogg"
                | "opus"
        )
    )
}

/// Stack a thread that has the viewers decode a picture needs: their decoders
/// (PDF layout, AV1...) recurse deeply. Every treatment that makes miniatures
/// gives its workers this much.
pub const VIEWER_STACK_SIZE: usize = 16 * 1024 * 1024;

/// The miniature of `source` (a file named `name`), `side` pixels at most.
pub fn make(source: &Arc<dyn DataSource>, name: &str, side: u32) -> Outcome {
    match make_picture(&ViewerRegistry::with_defaults(), source, name, side) {
        Outcome::Unsupported => recording_frame(source, name, side),
        other => other,
    }
}

/// [`make`] for what is only ever a picture (a profile picture): never a
/// recording's frame, and the registry is the caller's, built once for many.
pub fn make_picture(
    registry: &ViewerRegistry,
    source: &Arc<dyn DataSource>,
    name: &str,
    side: u32,
) -> Outcome {
    let out = match registry.picture(source, name) {
        Ok(Some(out)) => out,
        Ok(None) => return Outcome::Unsupported,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    if u64::from(out.width) * u64::from(out.height) > MAX_PIXELS {
        return Outcome::Failed("picture too large".into());
    }
    match reduce(&out.data, side) {
        Ok(t) => Outcome::Made(t),
        Err(e) => Outcome::Failed(e),
    }
}

/// A miniature as a `data:` URL, what the web view draws without a request.
pub fn data_url(jpeg: &[u8]) -> String {
    use base64::Engine;
    format!(
        "data:image/jpeg;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(jpeg)
    )
}

/// Whether `head` (the file's first bytes) or `name` says a recording in a
/// container the media viewer does not read: ASF/WMV, FLV, MPEG program or
/// transport streams, RealMedia, Ogg video.
fn other_recording(head: &[u8], name: &str) -> bool {
    const ASF: [u8; 8] = [0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11];
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    let ts = |at: usize| head.get(at) == Some(&0x47) && head.get(at + 188) == Some(&0x47);
    let by_name = matches!(
        ext.as_deref(),
        Some(
            "wmv" | "asf" | "flv" | "f4v" | "mpg" | "mpeg" | "vob" | "ogv" | "divx" | "rm" | "rmvb"
        )
    );
    head.starts_with(&ASF)
        // A video recorder's stream (Dahua `DHAV` frames; FFmpeg's `dhav` demuxer).
        || head.starts_with(b"DHAV")
        || head.starts_with(b"DAHUA")
        || head.starts_with(b"FLV\x01")
        || head.starts_with(&[0, 0, 1, 0xBA])
        || head.starts_with(b".RMF")
        || ts(0)
        || ts(4)
        // Named as a recording and not empty (a zero-filled file reads nothing).
        || by_name && head.iter().any(|&b| b != 0)
}

/// A frame of a recording the viewers do not read, from the media helper.
fn recording_frame(source: &Arc<dyn DataSource>, name: &str, side: u32) -> Outcome {
    let Some(setup) = crate::media::configured() else {
        return Outcome::Unsupported;
    };
    let head = source.read_range(0..4096).unwrap_or_default();
    if !other_recording(&head, name) {
        return Outcome::Unsupported;
    }
    let wanted = forensics_media_protocol::FrameWanted {
        at_permille: 100,
        max_side: side,
    };
    match crate::media::inspect_once(&setup, source.as_ref(), Some(wanted)) {
        Ok(i) => match i.frame {
            Some(f) if f.is_valid() => match encode(&f.rgb, f.width, f.height) {
                Ok(jpeg) => Outcome::Made(Thumbnail {
                    width: f.width,
                    height: f.height,
                    jpeg,
                }),
                Err(e) => Outcome::Failed(e),
            },
            // Read, but without a picture (an audio-only file): nothing to draw.
            _ if i.frame_error.is_none() => Outcome::Unsupported,
            _ => Outcome::Failed(i.frame_error.unwrap_or_default()),
        },
        Err(e) => Outcome::Failed(e.to_string()),
    }
}

fn encode(rgb: &[u8], w: u32, h: u32) -> Result<Vec<u8>, String> {
    let mut jpeg = Cursor::new(Vec::new());
    JpegEncoder::new_with_quality(&mut jpeg, 78)
        .encode(rgb, w, h, ExtendedColorType::Rgb8)
        .map_err(|e| e.to_string())?;
    Ok(jpeg.into_inner())
}

/// `data` (any picture the `image` crate reads) reduced to `side`, as a JPEG
/// (transparency over white).
fn reduce(data: &[u8], side: u32) -> Result<Thumbnail, String> {
    let picture = image::load_from_memory(data).map_err(|e| e.to_string())?;
    let small = picture.resize(side, side, FilterType::Triangle);
    let rgba = small.to_rgba8();
    let (w, h) = rgba.dimensions();
    let mut rgb = Vec::with_capacity(w as usize * h as usize * 3);
    for p in rgba.pixels() {
        let a = u32::from(p[3]);
        for c in &p.0[..3] {
            rgb.push(((u32::from(*c) * a + 255 * (255 - a)) / 255) as u8);
        }
    }
    Ok(Thumbnail {
        width: w,
        height: h,
        jpeg: encode(&rgb, w, h)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_fn(w, h, |x, y| {
            image::Rgba([(x % 256) as u8, (y % 256) as u8, 90, 255])
        });
        let mut out = Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn a_video_recorders_stream_is_a_recording_to_take_a_frame_of() {
        assert!(probably_picture(
            "2026-01-02 03.04.05 - 04.00.00 (0-12).dav"
        ));
        assert!(other_recording(b"DHAV\xfd\x00\x01\x00", "x.dav"));
        assert!(other_recording(b"DAHUA\x00", "export"));
        assert!(!other_recording(b"DHAX", "x.bin"));
    }

    #[test]
    fn a_picture_is_reduced_to_a_jpeg_keeping_its_proportions() {
        let t = reduce(&png(800, 400), 100).unwrap();
        assert_eq!((t.width, t.height), (100, 50));
        assert_eq!(&t.jpeg[..2], &[0xFF, 0xD8]);
        // Never enlarged beyond what the side asks for, never empty.
        let t = reduce(&png(1, 1), 100).unwrap();
        assert!(t.width >= 1 && t.height >= 1);
    }

    #[test]
    fn files_are_made_unsupported_or_failed_not_panicked_on() {
        let image: Arc<dyn DataSource> = Arc::new(BytesSource::new(png(300, 200)));
        assert!(matches!(make(&image, "a.png", SIDE), Outcome::Made(t) if t.width == 256));
        let text: Arc<dyn DataSource> = Arc::new(BytesSource::new(b"hello world".to_vec()));
        assert!(matches!(make(&text, "a.txt", SIDE), Outcome::Unsupported));
        // A cut picture: a miniature of what could be decoded, or a failure.
        let mut cut = png(300, 200);
        cut.truncate(cut.len() / 2);
        let cut: Arc<dyn DataSource> = Arc::new(BytesSource::new(cut));
        assert!(matches!(
            make(&cut, "a.png", SIDE),
            Outcome::Made(_) | Outcome::Failed(_)
        ));
        let junk: Arc<dyn DataSource> = Arc::new(BytesSource::new(vec![0xFF; 64]));
        assert!(!matches!(make(&junk, "a.jpg", SIDE), Outcome::Made(_)));
        assert!(
            probably_picture("X.JPG") && probably_picture("a.pdf") && !probably_picture("a.txt")
        );
    }

    /// Real files: a PDF's first page, a HEIC, an AVIF, an HEVC video's frame
    /// and an audio file's cover each give a miniature; a text, a plain
    /// audio file and an H.264 video (no helper here) give none.
    #[test]
    fn real_files_give_their_miniature() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
        let open = |rel: &str| -> Arc<dyn DataSource> {
            Arc::new(crate::datasource::file_source::FileDataSource::open(&root.join(rel)).unwrap())
        };
        for rel in [
            "pdf/embedded.pdf",
            "hevc/apple.heic",
            "media/clip_hevc.mp4",
            "media/song.mp3",
        ] {
            let started = std::time::Instant::now();
            let out = make(&open(rel), rel.rsplit('/').next().unwrap(), SIDE);
            let Outcome::Made(t) = out else {
                panic!("{rel}: no miniature")
            };
            assert!(
                t.width.max(t.height) <= SIDE && t.width.min(t.height) > 0,
                "{rel}"
            );
            assert_eq!(&t.jpeg[..2], &[0xFF, 0xD8]);
            println!(
                "{rel}: {}x{} {} bytes in {:?}",
                t.width,
                t.height,
                t.jpeg.len(),
                started.elapsed()
            );
        }
        assert!(matches!(
            make(&open("media/tone.wav"), "tone.wav", SIDE),
            Outcome::Unsupported
        ));
    }

    /// `FORENSICS_THUMB_PROBE=<picture>`: how long its miniature takes.
    #[test]
    #[ignore]
    fn real_probe_timing() {
        let Ok(path) = std::env::var("FORENSICS_THUMB_PROBE") else {
            return;
        };
        let path = std::path::Path::new(&path);
        let source: Arc<dyn DataSource> =
            Arc::new(crate::datasource::file_source::FileDataSource::open(path).unwrap());
        let started = std::time::Instant::now();
        let out = make(&source, &path.file_name().unwrap().to_string_lossy(), SIDE);
        println!(
            "{}: {} in {:?}",
            path.display(),
            match out {
                Outcome::Made(t) => format!("{}x{} {} bytes", t.width, t.height, t.jpeg.len()),
                Outcome::Unsupported => "unsupported".into(),
                Outcome::Failed(e) => format!("failed: {e}"),
            },
            started.elapsed()
        );
    }
}
