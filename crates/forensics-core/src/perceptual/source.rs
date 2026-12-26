//! The pictures a file gives a perceptual hash: an image as the viewers draw
//! it (`ViewerRegistry::picture`, never the platform's decoders), or frames of
//! a recording taken by the media helper (FFmpeg, sandboxed) -- the same two
//! sources as the miniatures (`thumbnail`).

use std::sync::Arc;

use forensics_media_protocol::FrameWanted;

use super::Base;
use crate::datasource::DataSource;
use crate::viewer::ViewerRegistry;

/// A picture larger than this (pixels) is not decoded.
const MAX_PIXELS: u64 = 120_000_000;
/// The longer side of the frames asked of the media helper: far more than the
/// 64 x 64 a hash is made from.
const FRAME_SIDE: u32 = 512;
/// Frames of one recording at most.
pub const MAX_FRAMES: u32 = 9;

/// What a file is worth to a perceptual hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Image,
    Video,
}

/// Whether `name` is an image or a recording, from its extension alone (a
/// treatment's choice of files, told from the row without a read). Documents
/// (PDF, Office) are not: their first page is no picture of their content.
pub fn kind(name: &str) -> Option<Kind> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "jpe" | "jfif" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp"
        | "heic" | "heif" | "avif" | "tga" | "psd" | "pfi" | "cr2" | "cr3" | "nef" | "arw"
        | "dng" | "orf" | "rw2" | "raf" => Some(Kind::Image),
        "mp4" | "m4v" | "mov" | "qt" | "avi" | "mkv" | "webm" | "3gp" | "mpg" | "mpeg" | "wmv"
        | "flv" | "asf" | "f4v" | "ts" | "m2ts" | "mts" | "vob" | "rm" | "rmvb" | "ogv"
        | "divx" => Some(Kind::Video),
        _ => None,
    }
}

/// What a file gave.
pub enum Outcome {
    /// The pictures, each with its index (an image's is 0, a recording's is
    /// its frame's rank).
    Made(Vec<(u32, Base)>),
    /// Nothing to hash: not a picture the viewers read, a recording without
    /// picture, no media helper here.
    Unsupported,
    /// A picture under the smallest side asked: an icon, a tracking pixel.
    TooSmall,
    /// A picture or recording that could not be decoded (damaged).
    Failed(String),
}

/// An image's picture. Pictures with a side under `min_side` are left out.
/// `native_pdq`: PDQ is to be made from the picture's own resolution (see
/// [`Base::from_rgba8_pdq`]).
pub fn image(source: &Arc<dyn DataSource>, name: &str, min_side: u32, native_pdq: bool) -> Outcome {
    let out = match ViewerRegistry::with_defaults().picture(source, name) {
        Ok(Some(out)) => out,
        Ok(None) => return Outcome::Unsupported,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    if out.width.min(out.height) < min_side {
        return Outcome::TooSmall;
    }
    if u64::from(out.width) * u64::from(out.height) > MAX_PIXELS {
        return Outcome::Failed("picture too large".into());
    }
    let rgba = match image::load_from_memory(&out.data) {
        Ok(p) => p.to_rgba8(),
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let (w, h) = rgba.dimensions();
    match Base::from_rgba8_pdq(w as usize, h as usize, rgba.as_raw(), native_pdq) {
        Some(b) => Outcome::Made(vec![(0, b)]),
        None => Outcome::Failed("empty picture".into()),
    }
}

/// Where the `frames` frames of a recording are taken, in thousandths of its
/// duration: evenly, away from both ends (a first frame is often black).
pub fn frame_positions(frames: u32) -> Vec<u16> {
    let frames = frames.clamp(1, MAX_FRAMES);
    (1..=frames)
        .map(|i| (i * 1000 / (frames + 1)) as u16)
        .collect()
}

/// Whether `source`, named `name`, may be a recording at all: not empty, and
/// -- for the extensions other things use (`.ts` is TypeScript as often as it
/// is an MPEG transport stream) -- carrying a transport stream's sync bytes.
pub fn may_be_a_recording(source: &Arc<dyn DataSource>, name: &str) -> bool {
    if source.is_empty() {
        return false;
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    if !matches!(ext.as_deref(), Some("ts" | "m2ts" | "mts")) {
        return true;
    }
    // 0x47 every 188 bytes (192 with the 4-byte time stamp of a Blu-ray's).
    let head = source.read_range(0..4096).unwrap_or_default();
    let sync = |at: usize, period: usize| {
        head.get(at) == Some(&0x47) && head.get(at + period) == Some(&0x47)
    };
    [0, 4].iter().any(|&at| sync(at, 188) || sync(at, 192))
}

/// `frames` pictures of a recording, through one helper process.
pub fn recording(
    source: &Arc<dyn DataSource>,
    name: &str,
    frames: u32,
    min_side: u32,
    native_pdq: bool,
    cancel: &crate::job::CancellationToken,
) -> Outcome {
    if !may_be_a_recording(source, name) {
        return Outcome::Unsupported;
    }
    let Some(setup) = crate::media::configured() else {
        return Outcome::Unsupported;
    };
    let mut session = match crate::media::HelperSession::start(&setup) {
        Ok(s) => s,
        Err(crate::media::MediaError::Unavailable(_)) => return Outcome::Unsupported,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let mut made = Vec::new();
    let mut error = None;
    let mut small = false;
    for (rank, at_permille) in frame_positions(frames).into_iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        let wanted = FrameWanted {
            at_permille,
            max_side: FRAME_SIDE,
        };
        match session.inspect(source.as_ref(), Some(wanted)) {
            Ok(i) => match i.frame {
                Some(f) if f.is_valid() => {
                    if f.width.min(f.height) < min_side {
                        small = true;
                        continue;
                    }
                    let rgba: Vec<u8> = f
                        .rgb
                        .chunks_exact(3)
                        .flat_map(|p| [p[0], p[1], p[2], 255])
                        .collect();
                    if let Some(b) =
                        Base::from_rgba8_pdq(f.width as usize, f.height as usize, &rgba, native_pdq)
                    {
                        made.push((rank as u32, b));
                    }
                }
                // Read, without a picture (an audio-only file): the same for
                // every position.
                _ => error = error.or(i.frame_error),
            },
            // A recording the helper gave up on or was stopped on: its next
            // positions would be no better.
            Err(e) => {
                error = Some(e.to_string());
                break;
            }
        }
    }
    match (made.is_empty(), small, error) {
        (false, ..) => Outcome::Made(made),
        (true, true, _) => Outcome::TooSmall,
        (true, false, Some(e)) => Outcome::Failed(e),
        (true, false, None) => Outcome::Unsupported,
    }
}
