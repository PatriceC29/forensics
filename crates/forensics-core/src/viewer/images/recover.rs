//! Decoding a damaged picture as far as it goes. Each function returns the
//! picture and whether it is partial; an error only when nothing at all
//! could be decoded (not even the header).

use std::io::Cursor;

use ::image::{DynamicImage, ImageBuffer, ImageFormat, ImageReader, Limits};

use super::MAX_ALLOC;
use crate::error::ForensicsError;

fn err(e: impl std::fmt::Display) -> ForensicsError {
    ForensicsError::Viewer(e.to_string())
}

/// Largest side a decoder accepts (a damaged header can claim 65535 x
/// 65535 for a 1 KB file).
const MAX_DIMENSION: usize = 30_000;

/// A JPEG, decoded leniently: corrupt entropy data and a missing end are
/// tolerated (the undecoded blocks stay gray). Partial when the file has
/// no end-of-image marker (truncated).
pub(super) fn jpeg(bytes: &[u8]) -> Result<(DynamicImage, bool), ForensicsError> {
    use zune_jpeg::zune_core::bytestream::ZCursor;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    let options = DecoderOptions::default()
        .set_strict_mode(false)
        .set_max_width(MAX_DIMENSION)
        .set_max_height(MAX_DIMENSION)
        .jpeg_set_out_colorspace(ColorSpace::RGB);
    let decode = |data: &[u8]| -> Result<DynamicImage, ForensicsError> {
        let mut decoder = zune_jpeg::JpegDecoder::new_with_options(ZCursor::new(data), options);
        decoder.decode_headers().map_err(err)?;
        let info = decoder
            .info()
            .ok_or_else(|| err("en-tête JPEG illisible"))?;
        let (width, height) = (u32::from(info.width), u32::from(info.height));
        if u64::from(width) * u64::from(height) * 3 > MAX_ALLOC {
            return Err(err("image JPEG trop grande"));
        }
        let pixels = decoder.decode().map_err(err)?;
        ImageBuffer::from_raw(width, height, pixels)
            .map(DynamicImage::ImageRgb8)
            .ok_or_else(|| err("données JPEG incohérentes"))
    };
    let first = match decode(bytes) {
        Ok(img) => return Ok((img, !has_jpeg_end(bytes))),
        Err(e) => e,
    };
    // Cut short: given an end where the data stops, the decoder keeps the
    // blocks it had and fills the rest.
    let mut ended = bytes.to_vec();
    ended.extend_from_slice(&[0xFF, 0xD9]);
    decode(&ended).map(|img| (img, true)).map_err(|_| first)
}

/// A four-component JPEG (CMYK, or YCCK -- Adobe's CMYK carried as YCC) as
/// its raw CMYK samples `(samples, width, height)`, **not** converted to RGB
/// and **not** re-inverted: a PDF says by its own `/Decode` whether the file's
/// values are inverted, and `zune-jpeg`'s own RGB conversion assumes they
/// always are (a PDF's CMYK picture came out black). `None` for anything else
/// or a file the decoder cannot read whole.
pub(crate) fn jpeg_cmyk(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    use zune_jpeg::zune_core::bytestream::ZCursor;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    let options = DecoderOptions::default()
        .set_strict_mode(false)
        .set_max_width(MAX_DIMENSION)
        .set_max_height(MAX_DIMENSION);
    let mut decoder = zune_jpeg::JpegDecoder::new_with_options(ZCursor::new(bytes), options);
    decoder.decode_headers().ok()?;
    let input = decoder.input_colorspace()?;
    if !matches!(input, ColorSpace::CMYK | ColorSpace::YCCK) {
        return None;
    }
    let info = decoder.info()?;
    let (width, height) = (u32::from(info.width), u32::from(info.height));
    if u64::from(width) * u64::from(height) * 4 > MAX_ALLOC {
        return None;
    }
    decoder.set_options(options.jpeg_set_out_colorspace(input));
    let mut samples = decoder.decode().ok()?;
    if samples.len() != width as usize * height as usize * 4 {
        return None;
    }
    if input == ColorSpace::YCCK {
        // libjpeg's YCCK to CMYK: YCC to RGB, then C, M, Y = 255 - R, G, B.
        for px in samples.chunks_exact_mut(4) {
            let (y, cb, cr) = (
                f32::from(px[0]),
                f32::from(px[1]) - 128.0,
                f32::from(px[2]) - 128.0,
            );
            let r = y + 1.402 * cr;
            let g = y - 0.344_136 * cb - 0.714_136 * cr;
            let b = y + 1.772 * cb;
            px[0] = 255 - r.clamp(0.0, 255.0).round() as u8;
            px[1] = 255 - g.clamp(0.0, 255.0).round() as u8;
            px[2] = 255 - b.clamp(0.0, 255.0).round() as u8;
        }
    }
    Some((samples, width, height))
}

/// An end-of-image marker in the last bytes (trailing padding allowed).
fn has_jpeg_end(bytes: &[u8]) -> bool {
    let tail = &bytes[bytes.len().saturating_sub(4096)..];
    tail.windows(2).any(|w| w == [0xFF, 0xD9])
}

/// Apple's own PNG, as Xcode writes the pictures of an iPhone's applications: a
/// `CgBI` chunk first, the pixels' stream without its zlib wrapping, blue before
/// red, colours multiplied by their opacity. The same file as a plain PNG, and
/// whether its fourth channel is an opacity (`CgBI` holds a `CGBitmapInfo`, whose
/// low five bits are 5 or 6 when it is only filling); `None` for any other PNG.
fn unwrap_apple(bytes: &[u8]) -> Option<(Vec<u8>, bool)> {
    let chunk = |at: usize| {
        let len = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        let kind = bytes.get(at + 4..at + 8)?;
        // Cut short: what is left of it.
        let end = (at + 8).saturating_add(len).min(bytes.len());
        Some((kind, &bytes[at + 8..end], end + 4))
    };
    let put = |out: &mut Vec<u8>, kind: &[u8], body: &[u8]| {
        out.extend((body.len() as u32).to_be_bytes());
        out.extend(kind);
        out.extend(body);
        out.extend([0; 4]); // checksums aren't looked at
    };
    let (kind, info, mut at) = chunk(8)?;
    if kind != b"CgBI" {
        return None;
    }
    let opacity = !matches!(info.last().map(|b| b & 0x1f), Some(5 | 6));
    let mut out = bytes[..8].to_vec();
    let mut pixels = vec![0x78, 0x01];
    while let Some((kind, body, next)) = chunk(at) {
        match kind {
            b"IDAT" => pixels.extend(body),
            b"IEND" => break,
            b"CgBI" => {}
            _ => put(&mut out, kind, body),
        }
        at = next;
    }
    pixels.extend([0; 4]);
    put(&mut out, b"IDAT", &pixels);
    put(&mut out, b"IEND", &[]);
    Some((out, opacity))
}

/// The pixels of [`unwrap_apple`]'s picture as any other's.
fn from_apple(img: DynamicImage, opacity: bool) -> DynamicImage {
    let mut img = img.into_rgba8();
    for p in img.pixels_mut() {
        let [b, g, r, a] = p.0;
        let plain = |c: u8| {
            let a = u32::from(a).max(1);
            ((u32::from(c) * 255 + a / 2) / a).min(255) as u8
        };
        p.0 = if opacity {
            [plain(r), plain(g), plain(b), a]
        } else {
            [r, g, b, 255]
        };
    }
    DynamicImage::ImageRgba8(img)
}

/// A PNG, decoded as far as its data goes: checksums aren't checked (a
/// flipped bit must not cost the whole picture) and the rows decoded before
/// a broken or missing chunk are kept. Returns `(picture, partial, frames)`
/// -- `frames` > 1 for an animated PNG (its first frame is shown).
pub(super) fn png(bytes: &[u8]) -> Result<(DynamicImage, bool, u32), ForensicsError> {
    if let Some((plain, opacity)) = unwrap_apple(bytes) {
        let (img, partial, frames) = png(&plain)?;
        return Ok((from_apple(img, opacity), partial, frames));
    }
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    decoder.ignore_checksums(true);
    let mut reader = decoder.read_info().map_err(err)?;
    let info = reader.info();
    let (width, height) = (info.width, info.height);
    let frames = info.animation_control.map_or(1, |a| a.num_frames);
    if width as usize > MAX_DIMENSION || height as usize > MAX_DIMENSION {
        return Err(err("image PNG trop grande"));
    }
    let (color, _) = reader.output_color_type();
    let channels: usize = match color {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => return Err(err("palette PNG non développée")),
    };
    let size = width as usize * height as usize * channels;
    if size as u64 > MAX_ALLOC {
        return Err(err("image PNG trop grande"));
    }
    // Rows one at a time: a broken chunk ends the picture there, the rows
    // already decoded stay (an interlaced picture keeps its finished passes'
    // pixels, by its own layout).
    let mut buf = vec![0u8; size];
    let partial = if info.interlaced {
        reader.next_frame(&mut buf).is_err()
    } else {
        let line = width as usize * channels;
        let mut y = 0usize;
        loop {
            match reader.next_row() {
                Ok(Some(row)) => {
                    let data = row.data();
                    if let Some(dst) = buf.get_mut(y * line..(y + 1) * line) {
                        let n = data.len().min(line);
                        dst[..n].copy_from_slice(&data[..n]);
                    }
                    y += 1;
                }
                Ok(None) => break y < height as usize,
                Err(_) => break true,
            }
        }
    };
    let img = match channels {
        1 => ImageBuffer::from_raw(width, height, buf).map(DynamicImage::ImageLuma8),
        2 => ImageBuffer::from_raw(width, height, buf).map(DynamicImage::ImageLumaA8),
        3 => ImageBuffer::from_raw(width, height, buf).map(DynamicImage::ImageRgb8),
        _ => ImageBuffer::from_raw(width, height, buf).map(DynamicImage::ImageRgba8),
    }
    .ok_or_else(|| err("données PNG incohérentes"))?;
    Ok((img, partial, frames))
}

fn limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_alloc = Some(MAX_ALLOC);
    limits.max_image_width = Some(MAX_DIMENSION as u32);
    limits.max_image_height = Some(MAX_DIMENSION as u32);
    limits
}

/// The first frame of a GIF whose LZW stream breaks: the rows decoded before
/// the break are kept (the rest is transparent) -- 16 of the 658 GIFs of a
/// real case failed whole otherwise. `None` for an interlaced frame (its rows
/// are not in order until the end) or a file whose first frame has no
/// readable start.
pub(super) fn gif(bytes: &[u8]) -> Option<DynamicImage> {
    let mut options = ::gif::DecodeOptions::new();
    options.set_color_output(::gif::ColorOutput::RGBA);
    let mut decoder = options.read_info(Cursor::new(bytes)).ok()?;
    let (width, height) = (usize::from(decoder.width()), usize::from(decoder.height()));
    if width == 0 || height == 0 || (width * height * 4) as u64 > MAX_ALLOC {
        return None;
    }
    let frame = decoder.next_frame_info().ok()??;
    let (left, top, fw, fh) = (
        usize::from(frame.left),
        usize::from(frame.top),
        usize::from(frame.width),
        usize::from(frame.height),
    );
    if frame.interlaced || fw == 0 || fh == 0 || (fw * fh * 4) as u64 > MAX_ALLOC {
        return None;
    }
    let mut rows = vec![0u8; fw * fh * 4];
    let line = fw * 4;
    // Two rows at a time (the decoder wants a whole number of pixel pairs).
    let mut got = 0;
    while got < rows.len() {
        let end = (got + 2 * line).min(rows.len());
        match decoder.fill_buffer(&mut rows[got..end]) {
            Ok(true) => got = end,
            _ => break,
        }
    }
    let mut canvas = vec![0u8; width * height * 4];
    for y in 0..fh.min(height.saturating_sub(top)) {
        let w = fw.min(width.saturating_sub(left));
        let from = y * line;
        let to = ((top + y) * width + left) * 4;
        canvas[to..to + w * 4].copy_from_slice(&rows[from..from + w * 4]);
    }
    ImageBuffer::from_raw(width as u32, height as u32, canvas).map(DynamicImage::ImageRgba8)
}

/// Any other format the `image` crate reads. A truncated file (the commonest
/// damage) is decoded again padded with zeros past its end: the missing
/// part comes out black instead of failing the picture.
pub(super) fn generic(
    bytes: &[u8],
    format: ImageFormat,
) -> Result<(DynamicImage, bool), ForensicsError> {
    let reader = |data: &[u8]| {
        let mut r = ImageReader::with_format(Cursor::new(data.to_vec()), format);
        r.limits(limits());
        r
    };
    let first = match reader(bytes).decode() {
        Ok(img) => return Ok((img, false)),
        Err(e) => e,
    };
    let (width, height) = reader(bytes).into_dimensions().map_err(|_| err(&first))?;
    let missing = (u64::from(width) * u64::from(height) * 8).min(256 * 1024 * 1024);
    let mut padded = Vec::with_capacity(bytes.len() + missing as usize);
    padded.extend_from_slice(bytes);
    padded.resize(bytes.len() + missing as usize, 0);
    reader(&padded)
        .decode()
        .map(|img| (img, true))
        .map_err(|_| err(first))
}
