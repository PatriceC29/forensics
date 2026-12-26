//! The image viewer: every picture format of the "Images" category,
//! decoded here (never by the platform) into a PNG for the "Aperçu" tab.
//!
//! - Bitmap formats go through tolerant decoders (`recover`): a truncated or
//!   damaged JPEG/PNG/TIFF/BMP shows what was decoded, the rest blank.
//! - Formats whose picture can't be decoded here show the preview stored in
//!   the file (`embedded`): a camera RAW's JPEG, a Photoshop thumbnail, an
//!   Illustrator/EPS one -- said so (`ViewerNote::EmbeddedPreview`).
//! - Illustrator files (PDF-compatible) drawn by a PDF renderer written here
//!   (`pdf`); EPS and PostScript Illustrator files by a PostScript
//!   interpreter written here (`ps`).
//! - Photoshop's composite image is decoded by hand (`psd`), so is PhotoFiltre's
//!   (`pfi`); SVG is rendered by `resvg` with no file or network access
//!   (`svg`).
//! - Windows Metafiles (`.wmf`) are drawn by a GDI interpreter written here
//!   (`wmf`), Enhanced Metafiles (`.emf`) by another (`emf`), both on `tiny-skia`.
//! - HEIC and AVIF: the HEIF container read by hand (`heif`), its pictures
//!   decoded by a hand-written HEVC intra decoder (`hevc`) or by `rav1d`
//!   (`av1`), converted by `yuv`.

mod animated;
mod av1;
mod embedded;
mod emf;
mod encoding;
mod fonts;
mod heif;
mod hevc;
mod icns;
mod pdf;
pub(crate) use pdf::embedded_parts as pdf_parts;
pub(crate) use pdf::extract_text as pdf_text;
pub(crate) use pdf::render_sized as pdf_page_sized;
mod pfi;
mod ps;
mod psd;
mod raw;
mod recover;
mod svg;
mod type1;
mod wmf;
mod yuv;

use ::image::{DynamicImage, GenericImageView, ImageFormat};

/// Whether `path` covers no area (empty, a point or a horizontal / vertical
/// line): filling it as a mask paints nothing, and tiny-skia says so in the
/// log each time -- so the renderers skip it (a page can have thousands).
pub(crate) fn covers_nothing(path: &resvg::tiny_skia::Path) -> bool {
    let b = path.bounds();
    b.width() <= 0.0 || b.height() <= 0.0
}

use std::sync::Arc;

use super::{read_tolerant, ViewOptions, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// Bytes read of a file at most (a picture file is rarely bigger; a
/// larger one is shown from its start, `ViewerNote::Truncated`).
const MAX_INPUT: u64 = 512 * 1024 * 1024;
/// A rendering larger than this is reduced (`ViewerNote::Reduced`).
const MAX_SIDE: u32 = 8192;
const MAX_PIXELS: u64 = 64_000_000;
/// What a decoder may allocate for one picture: a damaged header can claim
/// any size, and an allocation failure aborts the process.
pub(crate) const MAX_ALLOC: u64 = 1024 * 1024 * 1024;

/// Extensions of camera RAW files: TIFF-based or not, their own picture
/// data isn't decoded -- their embedded JPEG is shown.
const RAW_EXTENSIONS: &[&str] = &[
    "raw", "cr2", "cr3", "crw", "nef", "nrw", "arw", "srf", "sr2", "dng", "rw2", "orf", "pef",
    "raf", "srw", "x3f", "3fr", "erf", "kdc", "mos", "mrw",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Jpeg,
    Png,
    Gif,
    Bmp,
    Webp,
    Tiff,
    Ico,
    Cur,
    Icns,
    Tga,
    Psd,
    Pfi,
    Eps,
    Illustrator,
    Svg,
    Wmf,
    Emf,
    Heif,
    Raw,
    Pdf,
}

pub struct ImageViewer;

impl ViewerProvider for ImageViewer {
    fn name(&self) -> &'static str {
        "image"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        format_of(head, name).is_some()
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let page = options.page;
        let (bytes, unreadable, truncated) = read_tolerant(source.as_ref(), MAX_INPUT);
        let format = format_of(&bytes, name)
            .ok_or_else(|| ForensicsError::Viewer("format d'image non reconnu".into()))?;
        let mut notes = Vec::new();
        if unreadable {
            notes.push(ViewerNote::Unreadable);
        }
        if truncated {
            notes.push(ViewerNote::Truncated);
        }
        if format == Format::Svg {
            let mut out = svg::render(&bytes)?;
            out.notes.splice(0..0, notes);
            return Ok(Some(out));
        }
        if format == Format::Gif && !unreadable && !truncated {
            if let Some(out) = animated::render(&bytes, &notes) {
                return Ok(Some(out));
            }
        }
        let mut pages = 1;
        let img = decode(format, &bytes, name, &mut notes, page, &mut pages)?;
        let mut out = finish(img, notes)?;
        out.pages = pages.max(1);
        out.page = page.min(out.pages - 1);
        Ok(Some(out))
    }
}

fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// The picture format of a file starting with `head`, from its content;
/// the name only decides between formats the content can't tell apart (a
/// RAW vs a plain TIFF) or for those with no signature (TGA).
fn format_of(head: &[u8], name: &str) -> Option<Format> {
    let ext = extension(name);
    let raw_ext = RAW_EXTENSIONS.contains(&ext.as_str());
    let at = |offset: usize, magic: &[u8]| head.get(offset..offset + magic.len()) == Some(magic);
    if at(0, b"\xFF\xD8\xFF") {
        return Some(Format::Jpeg);
    }
    if at(0, b"\x89PNG\r\n\x1a\n") {
        return Some(Format::Png);
    }
    if at(0, b"GIF87a") || at(0, b"GIF89a") {
        return Some(Format::Gif);
    }
    if at(0, b"RIFF") && at(8, b"WEBP") {
        return Some(Format::Webp);
    }
    if at(0, b"8BPS") {
        return Some(Format::Psd);
    }
    if at(0, b"PhotoFiltre Image") {
        return Some(Format::Pfi);
    }
    if at(0, b"IIRO") || at(0, b"IIRS") || at(0, b"IIU\0") || at(0, b"FUJIFILMCCD-RAW") {
        return Some(Format::Raw);
    }
    if at(0, b"II*\0") || at(0, b"MM\0*") || at(0, b"II+\0") || at(0, b"MM\0+") {
        return Some(if raw_ext { Format::Raw } else { Format::Tiff });
    }
    if at(4, b"ftyp") {
        let brand = head.get(8..12).unwrap_or_default();
        if brand == b"crx " {
            return Some(Format::Raw);
        }
        if [
            b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis",
        ]
        .iter()
        .any(|b| brand == &b[..])
        {
            return Some(Format::Heif);
        }
    }
    if at(0, b"icns") && head.len() >= 16 {
        return Some(Format::Icns);
    }
    if at(0, b"\xC5\xD0\xD3\xC6") {
        return Some(Format::Eps);
    }
    if at(0, b"%!PS-Adobe") {
        return Some(if ext == "ai" {
            Format::Illustrator
        } else {
            Format::Eps
        });
    }
    if at(0, b"%PDF") && ext == "ai" {
        return Some(Format::Illustrator);
    }
    // A PDF's header may follow some leading bytes (within its first KiB).
    if head[..head.len().min(1024)]
        .windows(5)
        .any(|w| w == b"%PDF-")
    {
        return Some(Format::Pdf);
    }
    // Weak signatures (two to four bytes): only with the matching name.
    if at(0, b"BM") && (ext == "bmp" || ext == "dib" || bmp_header_plausible(head)) {
        return Some(Format::Bmp);
    }
    if at(0, b"\0\0\x01\0") && ext == "ico" {
        return Some(Format::Ico);
    }
    if at(0, b"\0\0\x02\0") && ext == "cur" {
        return Some(Format::Cur);
    }
    if ext == "tga" {
        return Some(Format::Tga);
    }
    if wmf::is_wmf(head) {
        return Some(Format::Wmf);
    }
    if emf::is_emf(head) {
        return Some(Format::Emf);
    }
    if ext == "svg" || ext == "svgz" || looks_like_svg(head) {
        return Some(Format::Svg);
    }
    if raw_ext {
        return Some(Format::Raw);
    }
    None
}

/// A `BM` file whose DIB header size is one of the real ones.
fn bmp_header_plausible(head: &[u8]) -> bool {
    head.get(14..18)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .is_some_and(|size| [12, 40, 52, 56, 64, 108, 124].contains(&size))
}

/// XML whose first element is `<svg` (within the first 4 KiB).
fn looks_like_svg(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&head[..head.len().min(4096)]);
    let text = text.trim_start_matches('\u{feff}').trim_start();
    (text.starts_with("<?xml") || text.starts_with("<!--") || text.starts_with("<svg"))
        && text.contains("<svg")
}

/// The longest side a picture is read at for OCR: larger ones are reduced.
const OCR_MAX_SIDE: u32 = 5000;
/// A picture smaller than this in either direction holds no readable text.
const OCR_MIN_SIDE: u32 = 24;

/// The picture of an image file as the OCR reads it, 8-bit grey -- `None`
/// for what is not a picture, is a PDF (read page by page elsewhere), a
/// vector drawing, or too small to hold text.
pub(crate) fn ocr_picture(source: &dyn DataSource, name: &str) -> Option<::image::GrayImage> {
    let (bytes, unreadable, truncated) = read_tolerant(source, MAX_INPUT);
    if unreadable || truncated {
        return None;
    }
    let format = format_of(&bytes, name)?;
    if matches!(
        format,
        Format::Pdf
            | Format::Svg
            | Format::Wmf
            | Format::Emf
            | Format::Eps
            | Format::Illustrator
            | Format::Psd
            | Format::Raw
    ) {
        return None;
    }
    let mut notes = Vec::new();
    let mut pages = 1;
    let img = decode(format, &bytes, name, &mut notes, 0, &mut pages).ok()?;
    let (w, h) = img.dimensions();
    if w < OCR_MIN_SIDE || h < OCR_MIN_SIDE {
        return None;
    }
    let img = if w.max(h) > OCR_MAX_SIDE {
        img.thumbnail(OCR_MAX_SIDE, OCR_MAX_SIDE)
    } else {
        img
    };
    // Transparency over white, as a printed page.
    let rgba = img.to_rgba8();
    let mut flat = ::image::GrayImage::new(rgba.width(), rgba.height());
    for (x, y, p) in rgba.enumerate_pixels() {
        let a = u32::from(p[3]);
        let over = |c: u8| (u32::from(c) * a + 255 * (255 - a)) / 255;
        let g = (299 * over(p[0]) + 587 * over(p[1]) + 114 * over(p[2])) / 1000;
        flat.put_pixel(x, y, ::image::Luma([g as u8]));
    }
    Some(flat)
}

/// The picture of a file of `format`, as far as it can be decoded.
fn decode(
    format: Format,
    bytes: &[u8],
    name: &str,
    notes: &mut Vec<ViewerNote>,
    page: u32,
    pages: &mut u32,
) -> Result<DynamicImage, ForensicsError> {
    let partial = |(img, partial): (DynamicImage, bool), notes: &mut Vec<ViewerNote>| {
        if partial {
            notes.push(ViewerNote::Partial);
        }
        img
    };
    match format {
        Format::Jpeg => recover::jpeg(bytes).map(|r| partial(r, notes)),
        Format::Png => {
            let (img, broken, frames) = recover::png(bytes)?;
            if frames > 1 {
                notes.push(ViewerNote::OneOfSeveral { count: frames });
            }
            Ok(partial((img, broken), notes))
        }
        Format::Gif => recover::generic(bytes, ImageFormat::Gif)
            .or_else(|e| recover::gif(bytes).map(|img| (img, true)).ok_or(e))
            .map(|r| partial(r, notes)),
        Format::Bmp => recover::generic(bytes, ImageFormat::Bmp).map(|r| partial(r, notes)),
        Format::Webp => recover::generic(bytes, ImageFormat::WebP).map(|r| partial(r, notes)),
        Format::Tga => recover::generic(bytes, ImageFormat::Tga).map(|r| partial(r, notes)),
        Format::Ico | Format::Cur => {
            let count = bytes
                .get(4..6)
                .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
            if count > 1 {
                notes.push(ViewerNote::OneOfSeveral {
                    count: u32::from(count),
                });
            }
            // A cursor is an icon with hotspots: read as one.
            let mut icon = bytes.to_vec();
            if let Some(kind) = icon.get_mut(2) {
                *kind = 1;
            }
            match recover::generic(&icon, ImageFormat::Ico) {
                Ok(r) => Ok(partial(r, notes)),
                // The `image` crate takes only RGBA PNG entries: the
                // largest entry, if a PNG, decoded directly.
                Err(e) => embedded::largest_icon_png(bytes)
                    .and_then(|png| recover::png(png).ok())
                    .map(|(img, broken, _)| partial((img, broken), notes))
                    .ok_or(e),
            }
        }
        Format::Icns => icns::decode(bytes, notes),
        Format::Wmf => wmf::decode(bytes, notes),
        Format::Emf => emf::decode(bytes, notes),
        Format::Tiff => match recover::generic(bytes, ImageFormat::Tiff) {
            Ok(r) => Ok(partial(r, notes)),
            Err(e) => embedded_jpeg(bytes, "tiff", notes).ok_or(e),
        },
        Format::Raw => match raw::decode(bytes, name) {
            // The sensor data itself, developed.
            Ok(sensor) => {
                if sensor.partial {
                    notes.push(ViewerNote::Partial);
                }
                let (img, half) = raw::develop(&sensor);
                if half {
                    notes.push(ViewerNote::Reduced);
                }
                Ok(img)
            }
            // A format (or variant) not decoded yet: its embedded preview.
            Err(e) => embedded_jpeg(bytes, "raw", notes).ok_or(e),
        },
        Format::Psd => match psd::composite(bytes) {
            Ok(r) => Ok(partial(r, notes)),
            Err(e) => psd::thumbnail(bytes)
                .and_then(|jpeg| recover::jpeg(jpeg).ok())
                .map(|(img, _)| {
                    notes.push(ViewerNote::EmbeddedPreview { from: "psd" });
                    img
                })
                .ok_or(e),
        },
        Format::Pfi => match pfi::composite(bytes) {
            Ok(r) => Ok(partial(r, notes)),
            Err(e) => pfi::thumbnail(bytes)
                .map(|(img, _)| {
                    notes.push(ViewerNote::EmbeddedPreview { from: "pfi" });
                    img
                })
                .map_err(|_| e),
        },
        Format::Pdf | Format::Illustrator
            if format == Format::Pdf || bytes.starts_with(b"%PDF") =>
        {
            match pdf::render(bytes, page) {
                Ok(r) => {
                    *pages = r.pages;
                    if r.partial {
                        notes.push(ViewerNote::Partial);
                    }
                    if r.missing_fonts {
                        notes.push(ViewerNote::MissingFonts);
                    }
                    if r.substituted_fonts {
                        notes.push(ViewerNote::SubstitutedFonts);
                    }
                    Ok(r.image)
                }
                Err(e) if format == Format::Pdf => Err(e),
                // Drawn from its preview when the PDF can't be.
                Err(e) => xmp_jpeg(bytes, "illustrator", notes)
                    .or_else(|| embedded_jpeg(bytes, "illustrator", notes))
                    .ok_or(e),
            }
        }
        Format::Eps | Format::Illustrator => {
            // PostScript, drawn by the interpreter. A program that stopped
            // early or drew nothing gives way to the preview the producing
            // application stored, when there is one.
            let from = if format == Format::Eps {
                "eps"
            } else {
                "illustrator"
            };
            let drawn = ps::render(bytes, page).ok();
            if let Some(r) = &drawn {
                *pages = r.pages;
            }
            if let Some(e) = drawn.as_ref().and_then(|r| r.error) {
                tracing::debug!(error = e, "PostScript stopped early");
            }
            let complete = drawn.as_ref().is_some_and(|r| !r.partial && !r.blank);
            if !complete {
                let preview = embedded::eps_tiff_preview(bytes)
                    .and_then(|tiff| recover::generic(tiff, ImageFormat::Tiff).ok())
                    .map(|(img, _)| {
                        notes.push(ViewerNote::EmbeddedPreview { from });
                        img
                    })
                    .or_else(|| xmp_jpeg(bytes, from, notes))
                    .or_else(|| embedded_jpeg(bytes, from, notes));
                if let Some(img) = preview {
                    return Ok(img);
                }
            }
            match drawn {
                Some(r) => {
                    if r.partial {
                        notes.push(ViewerNote::Partial);
                    }
                    if r.missing_fonts {
                        notes.push(ViewerNote::MissingFonts);
                    }
                    if r.substituted_fonts {
                        notes.push(ViewerNote::SubstitutedFonts);
                    }
                    Ok(r.image)
                }
                None => Err(no_picture(
                    "le programme PostScript n'a pas pu être exécuté",
                )),
            }
        }
        Format::Heif => {
            let mut broken = false;
            match heif::picture(bytes, &decode_coded, &mut broken) {
                Ok(img) => Ok(partial((img, broken), notes)),
                Err(e) => embedded_jpeg(bytes, "heif", notes).ok_or(e),
            }
        }
        Format::Svg => unreachable!("rendered by `svg`"),
        Format::Pdf => unreachable!("matched above"),
    }
}

/// A HEIF file's thumbnails as PNGs `(item, width, height, png)`, and its
/// Exif TIFF block -- for the embedded content of a HEIC or AVIF photo. A
/// decoder that panics on a damaged file gives nothing, not a crash.
pub(crate) type HeifThumbnail = (u32, u32, u32, Vec<u8>);

pub(crate) fn heif_extras(file: &[u8]) -> Option<(Vec<HeifThumbnail>, Option<Vec<u8>>)> {
    let extras = std::panic::catch_unwind(|| heif::extras(file, &decode_coded)).ok()??;
    let thumbnails = extras
        .thumbnails
        .into_iter()
        .filter_map(|(id, img)| {
            let out = finish(img, Vec::new()).ok()?;
            Some((id, out.width, out.height, out.data))
        })
        .collect();
    Some((thumbnails, extras.exif))
}

/// A video's first sample (`hvc1`/`hev1` HEVC, `av01` AV1) with its
/// sample entry's configuration box (`hvcC`/`av1C`), decoded to a PNG --
/// `None` for anything this crate has no decoder for or can't decode.
pub(crate) fn keyframe(
    codec: &[u8; 4],
    config_kind: &[u8; 4],
    config: &[u8],
    sample: &[u8],
) -> Option<Vec<u8>> {
    let props = heif::parse_property(config_kind, config)?;
    let yuv = decode_coded(codec, sample, &[props]).ok()?;
    let img = DynamicImage::ImageRgb8(yuv.to_rgb(None));
    finish(img, Vec::new()).ok().map(|out| out.data)
}

/// One coded HEIF item: AV1 (AVIF) or HEVC (HEIC).
fn decode_coded(
    kind: &[u8; 4],
    data: &[u8],
    props: &[heif::Property],
) -> Result<yuv::Yuv, ForensicsError> {
    match kind {
        b"av01" => {
            // The configuration OBUs (sequence header) first, when the
            // item's own data doesn't repeat them.
            let mut obus = props
                .iter()
                .find_map(|p| match p {
                    heif::Property::Av1Config(c) => Some(c.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            obus.extend_from_slice(data);
            av1::decode(&obus)
        }
        b"hvc1" | b"hev1" => {
            // The parameter sets of `hvcC`, then the item's own NAL units
            // (each behind a big-endian length).
            let (config, length_size) = props
                .iter()
                .find_map(|p| match p {
                    heif::Property::HevcConfig { nals, length_size } => {
                        Some((nals.clone(), *length_size))
                    }
                    _ => None,
                })
                .unwrap_or((Vec::new(), 4));
            let mut nals: Vec<&[u8]> = config.iter().map(Vec::as_slice).collect();
            let mut at = 0;
            while at + length_size <= data.len() {
                let len = data[at..at + length_size]
                    .iter()
                    .fold(0usize, |v, &b| (v << 8) | usize::from(b));
                at += length_size;
                let end = at.saturating_add(len).min(data.len());
                nals.push(&data[at..end]);
                at = end;
            }
            hevc::decode(&nals)
        }
        _ => Err(no_picture("codage d'image HEIF non pris en charge")),
    }
}

fn no_picture(why: &str) -> ForensicsError {
    ForensicsError::Viewer(why.to_string())
}

/// The largest JPEG stored inside `bytes`, decoded -- noted as a preview.
fn embedded_jpeg(
    bytes: &[u8],
    from: &'static str,
    notes: &mut Vec<ViewerNote>,
) -> Option<DynamicImage> {
    let range = embedded::largest_jpeg(bytes)?;
    let (img, _) = recover::jpeg(&bytes[range]).ok()?;
    notes.push(ViewerNote::EmbeddedPreview { from });
    Some(img)
}

/// The XMP thumbnail (`xmpGImg:image`) of `bytes`, decoded.
fn xmp_jpeg(bytes: &[u8], from: &'static str, notes: &mut Vec<ViewerNote>) -> Option<DynamicImage> {
    let jpeg = embedded::xmp_thumbnail(bytes)?;
    let (img, _) = recover::jpeg(&jpeg).ok()?;
    notes.push(ViewerNote::EmbeddedPreview { from });
    Some(img)
}

/// `img` reduced if it must be, as a PNG.
fn finish(img: DynamicImage, mut notes: Vec<ViewerNote>) -> Result<ViewerOutput, ForensicsError> {
    let (original_width, original_height) = img.dimensions();
    let too_big = original_width > MAX_SIDE
        || original_height > MAX_SIDE
        || u64::from(original_width) * u64::from(original_height) > MAX_PIXELS;
    let img = if too_big {
        notes.push(ViewerNote::Reduced);
        let side = (MAX_PIXELS as f64).sqrt() as u32;
        img.thumbnail(side.min(MAX_SIDE), side.min(MAX_SIDE))
    } else {
        img
    };
    let img = if img.color().has_alpha() {
        DynamicImage::ImageRgba8(img.to_rgba8())
    } else {
        DynamicImage::ImageRgb8(img.to_rgb8())
    };
    let (width, height) = img.dimensions();
    let mut data = Vec::new();
    let encoder = ::image::codecs::png::PngEncoder::new_with_quality(
        &mut data,
        ::image::codecs::png::CompressionType::Fast,
        ::image::codecs::png::FilterType::Adaptive,
    );
    img.write_with_encoder(encoder)
        .map_err(|e| ForensicsError::Viewer(e.to_string()))?;
    Ok(ViewerOutput {
        viewer: "image",
        mime_type: "image/png".into(),
        data,
        width,
        height,
        original_width,
        original_height,
        page: 0,
        pages: 1,
        notes,
        content: None,
    })
}

#[cfg(test)]
mod tests;
