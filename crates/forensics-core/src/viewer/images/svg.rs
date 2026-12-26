//! SVG (and gzipped SVGZ), rendered by `resvg` -- never handed to the web
//! view. No file or network is read: an `<image>` pointing outside the file
//! is left out (only images embedded as data URLs are drawn). Text uses the
//! machine's fonts (loaded once).

use std::sync::{Arc, OnceLock};

use resvg::{tiny_skia, usvg};

use super::super::ViewerOutput;
use crate::error::ForensicsError;

/// The rendering's longest side: a vector picture has no size of its own
/// worth keeping (a 16 px icon is drawn larger, a poster smaller).
const MIN_SIDE: f32 = 512.0;
const MAX_SIDE: f32 = 4096.0;

fn fonts() -> Arc<usvg::fontdb::Database> {
    static FONTS: OnceLock<Arc<usvg::fontdb::Database>> = OnceLock::new();
    Arc::clone(FONTS.get_or_init(|| {
        let mut db = usvg::fontdb::Database::new();
        db.load_system_fonts();
        Arc::new(db)
    }))
}

/// An SVGZ's text at most, once decompressed (here, before `usvg`, which would
/// decompress it whole).
const MAX_SVG_TEXT: u64 = 64 << 20;
/// Pixels of one picture embedded in the SVG, and of all of them, at most:
/// checked from their headers before `resvg` decodes them at full size.
const MAX_EMBEDDED_PIXELS: u64 = 64 << 20;
const MAX_EMBEDDED_TOTAL: u64 = 256 << 20;

pub(super) fn render(bytes: &[u8]) -> Result<ViewerOutput, ForensicsError> {
    let err = |e: &dyn std::fmt::Display| ForensicsError::Viewer(format!("SVG : {e}"));
    let unzipped;
    let bytes = if bytes.starts_with(&[0x1f, 0x8b]) {
        use std::io::Read;
        let mut text = Vec::new();
        flate2::read::GzDecoder::new(bytes)
            .take(MAX_SVG_TEXT + 1)
            .read_to_end(&mut text)
            .map_err(|e| err(&e))?;
        if text.len() as u64 > MAX_SVG_TEXT {
            return Err(err(&"SVGZ trop grand une fois décompressé"));
        }
        unzipped = text;
        &unzipped[..]
    } else {
        bytes
    };
    let budget = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let default_data = usvg::ImageHrefResolver::default_data_resolver();
    let options = usvg::Options {
        fontdb: fonts(),
        resources_dir: None,
        image_href_resolver: usvg::ImageHrefResolver {
            resolve_string: Box::new(|_, _| None),
            // An embedded picture is taken only once its header says a size
            // within bounds (and the pictures together within theirs); a
            // compressed SVG inside is left out (decompressed whole).
            resolve_data: Box::new(move |mime, data, opts| {
                if data.starts_with(&[0x1f, 0x8b]) {
                    return None;
                }
                if !mime.contains("svg") {
                    let (w, h) = image::ImageReader::new(std::io::Cursor::new(&data[..]))
                        .with_guessed_format()
                        .ok()?
                        .into_dimensions()
                        .ok()?;
                    let pixels = u64::from(w) * u64::from(h);
                    let before = budget.fetch_add(pixels, std::sync::atomic::Ordering::Relaxed);
                    if pixels > MAX_EMBEDDED_PIXELS || before + pixels > MAX_EMBEDDED_TOTAL {
                        return None;
                    }
                }
                default_data(mime, data, opts)
            }),
        },
        ..usvg::Options::default()
    };
    let tree = usvg::Tree::from_data(bytes, &options).map_err(|e| err(&e))?;
    let size = tree.size();
    let longest = size.width().max(size.height());
    if !longest.is_finite() || longest <= 0.0 {
        return Err(err(&"taille nulle"));
    }
    let scale = longest.clamp(MIN_SIDE, MAX_SIDE) / longest;
    let width = (size.width() * scale).ceil().max(1.0) as u32;
    let height = (size.height() * scale).ceil().max(1.0) as u32;
    let mut pixmap =
        tiny_skia::Pixmap::new(width, height).ok_or_else(|| err(&"taille invalide"))?;
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(scale, scale),
        &mut pixmap.as_mut(),
    );
    let data = pixmap.encode_png().map_err(|e| err(&e))?;
    Ok(ViewerOutput {
        viewer: "image",
        mime_type: "image/png".into(),
        data,
        width,
        height,
        original_width: size.width().ceil() as u32,
        original_height: size.height().ceil() as u32,
        page: 0,
        pages: 1,
        notes: Vec::new(),
        content: None,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    /// An SVGZ is drawn; one whose text passes the cap once decompressed is
    /// refused, never decompressed whole.
    #[test]
    fn an_svgz_is_drawn_and_a_bomb_refused() {
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>"#;
        assert!(super::render(&gz(svg)).is_ok());
        let mut bomb = svg.to_vec();
        bomb.extend(std::iter::repeat_n(
            b' ',
            (super::MAX_SVG_TEXT + 1) as usize,
        ));
        assert!(super::render(&gz(&bomb)).is_err());
    }
}
