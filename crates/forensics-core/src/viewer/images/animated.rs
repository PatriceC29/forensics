//! An animated GIF, shown animated: its frames are decoded here (the
//! `image` crate composes each onto the full canvas, disposal included) and
//! written again as an animated PNG, which the web view plays by itself --
//! it never decodes the evidence's own bytes.

use std::io::Cursor;

use ::image::codecs::gif::GifDecoder;
use ::image::{AnimationDecoder, ImageDecoder};

use super::{ViewerNote, ViewerOutput};

/// Frames kept at most.
const MAX_FRAMES: usize = 1000;
/// Pixels over all the frames at most (4 bytes each while held).
const MAX_TOTAL_PIXELS: u64 = 48_000_000;

/// The animated rendering of `bytes`, or `None` when it isn't one (a single
/// frame), is too big to hold, or can't be read to its end -- the caller then
/// shows the first frame as for any picture.
pub(super) fn render(bytes: &[u8], notes: &[ViewerNote]) -> Option<ViewerOutput> {
    let decoder = GifDecoder::new(Cursor::new(bytes)).ok()?;
    let (width, height) = decoder.dimensions();
    let area = u64::from(width) * u64::from(height);
    if area == 0 || area > MAX_TOTAL_PIXELS / 2 {
        return None;
    }
    let mut frames = Vec::new();
    for frame in decoder.into_frames() {
        let frame = frame.ok()?;
        let (num, den) = frame.delay().numer_denom_ms();
        let ms = num.checked_div(den).unwrap_or(0);
        let (left, top) = (frame.left(), frame.top());
        let buffer = frame.into_buffer();
        // A frame smaller than the canvas isn't composed: leave it to the
        // still rendering rather than guess.
        if buffer.dimensions() != (width, height) || left != 0 || top != 0 {
            return None;
        }
        frames.push((buffer, ms));
        if frames.len() > MAX_FRAMES || area * frames.len() as u64 > MAX_TOTAL_PIXELS {
            return None;
        }
    }
    if frames.len() < 2 {
        return None;
    }
    let mut data = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut data, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder.set_animated(frames.len() as u32, 0).ok()?;
        let mut writer = encoder.write_header().ok()?;
        for (buffer, ms) in &frames {
            // A delay of 0 (or 10 ms or less) is played at 10 frames/s by
            // browsers; say it.
            let ms = if *ms <= 10 { 100 } else { (*ms).min(60_000) };
            writer.set_frame_delay(ms as u16, 1000).ok()?;
            writer.write_image_data(buffer.as_raw()).ok()?;
        }
        writer.finish().ok()?;
    }
    let mut notes = notes.to_vec();
    notes.push(ViewerNote::Animated {
        count: frames.len() as u32,
    });
    Some(ViewerOutput {
        viewer: "image",
        mime_type: "image/png".into(),
        data,
        width,
        height,
        original_width: width,
        original_height: height,
        page: 0,
        pages: 1,
        notes,
        content: None,
    })
}
