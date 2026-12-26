//! PhotoFiltre Image (`.pfi`), PhotoFiltre's own format: the picture of its
//! first layer and, failing that, the thumbnail it keeps. The format is not
//! published (the author's old forum post gives a Pascal reader of its
//! properties, thumbnail and background only): this reader was written from
//! twelve real files -- raw and compressed, one to four layers -- and decodes
//! what they share:
//!
//! - **header** (293 bytes): `PhotoFiltre Image`, a version byte (3), width,
//!   height, then the resolution (dots per inch x 1000) as little-endian
//!   32-bit integers, zeros up to the thumbnail;
//! - **thumbnail**: a byte (1), the length `L` of what follows up to the first
//!   layer, `Thumbnail`, a compression code (0 raw, 1 zlib), width, height and
//!   the pixels -- 24-bit BGR, rows packed when raw and padded to four bytes
//!   when compressed (where a zlib stream, preceded by its length, replaces
//!   them);
//! - the **layer count** (the last four bytes of that block), then each layer:
//!   a length-prefixed name, a 46-byte record (opacity at 35, the compression
//!   code at 37, width at 38, height at 42), its pixels as the thumbnail's,
//!   and a 64-byte trailer.
//!
//! The first layer is named `Preview` when PhotoFiltre stored the merged
//! picture for other programs, as it did in nine of the twelve files; a file
//! with one layer has just `#0`. Layers are not composited here, and what
//! follows the layers (masks, selections) is not read.

use ::image::{DynamicImage, RgbImage};
use flate2::read::ZlibDecoder;
use std::io::Read;

use super::MAX_ALLOC;
use crate::error::ForensicsError;

const SIGNATURE: &[u8] = b"PhotoFiltre Image";
/// Where the thumbnail's block starts in every file seen.
const THUMBNAIL_AT: usize = 293;
/// Bytes of a layer's record between its name and its pixels (their
/// compression code and size included for a compressed one).
const RECORD: usize = 46;
/// A picture side past this is no picture.
const MAX_SIDE: u32 = 60_000;

fn err(msg: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("PhotoFiltre : {msg}"))
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.bytes.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    /// What is left, up to `n` bytes.
    fn take_up_to(&mut self, n: usize) -> &'a [u8] {
        let end = self.at.saturating_add(n).min(self.bytes.len());
        let s = &self.bytes[self.at.min(end)..end];
        self.at = end;
        s
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// A picture's pixels as read: 24-bit BGR, `partial` when the file ended
/// before them (the rest is white).
struct Pixels {
    rgb: Vec<u8>,
    partial: bool,
}

/// `width` x `height` pixels at the reader's position: raw, or -- when
/// `compressed` -- a length and a zlib stream. A stream's output may be packed
/// or padded rows (`stride`): either way it comes out packed.
fn pixels(
    r: &mut Reader,
    width: u32,
    height: u32,
    compressed: bool,
) -> Result<Pixels, ForensicsError> {
    if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
        return Err(err("dimensions invalides"));
    }
    let (w, h) = (width as usize, height as usize);
    let need = w * h * 3;
    if need as u64 > MAX_ALLOC {
        return Err(err("image trop grande"));
    }
    if !compressed {
        let data = r.take_up_to(need);
        let mut rgb = data.to_vec();
        let partial = rgb.len() < need;
        rgb.resize(need, 0xFF);
        return Ok(Pixels { rgb, partial });
    }
    let length = r.u32().ok_or_else(|| err("taille des pixels absente"))? as usize;
    let data = r.take_up_to(length);
    // Rows padded to four bytes, the largest an output can be.
    let stride = (w * 3 + 3) & !3;
    let limit = (stride * h) as u64 + 1;
    let mut out = Vec::new();
    let result = ZlibDecoder::new(data).take(limit).read_to_end(&mut out);
    if out.is_empty() {
        return Err(err(match result {
            Err(_) => "flux compressé illisible",
            Ok(_) => "flux compressé vide",
        }));
    }
    let complete = result.is_ok() && data.len() == length;
    // Told from the output's length: more than the packed size means padding.
    let mut rgb = if stride != w * 3 && out.len() > need {
        let mut packed = Vec::with_capacity(need);
        for row in out.chunks(stride).take(h) {
            packed.extend_from_slice(&row[..(w * 3).min(row.len())]);
        }
        packed
    } else {
        out
    };
    let partial = !complete || rgb.len() < need;
    rgb.resize(need, 0xFF);
    Ok(Pixels { rgb, partial })
}

fn picture(width: u32, height: u32, p: Pixels) -> Result<(DynamicImage, bool), ForensicsError> {
    // Stored blue first, like a Windows bitmap.
    let mut rgb = p.rgb;
    rgb.chunks_exact_mut(3).for_each(|px| px.swap(0, 2));
    let img = RgbImage::from_raw(width, height, rgb).ok_or_else(|| err("pixels incohérents"))?;
    Ok((DynamicImage::ImageRgb8(img), p.partial))
}

/// What the header and the thumbnail's block say.
struct Head {
    width: u32,
    height: u32,
    /// Where the first layer starts, and how many there are.
    layers_at: usize,
    layers: u32,
}

fn head(bytes: &[u8]) -> Result<Head, ForensicsError> {
    if !bytes.starts_with(SIGNATURE) {
        return Err(err("signature absente"));
    }
    let width = u32_at(bytes, 18).ok_or_else(|| err("en-tête tronqué"))?;
    let height = u32_at(bytes, 22).ok_or_else(|| err("en-tête tronqué"))?;
    if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
        return Err(err("dimensions invalides"));
    }
    if bytes.get(THUMBNAIL_AT) != Some(&1)
        || bytes.get(THUMBNAIL_AT + 5..THUMBNAIL_AT + 14) != Some(b"Thumbnail")
    {
        return Err(err("bloc de la miniature absent"));
    }
    let block = u32_at(bytes, THUMBNAIL_AT + 1).ok_or_else(|| err("en-tête tronqué"))? as usize;
    let layers_at = THUMBNAIL_AT + 5 + block;
    let layers = layers_at
        .checked_sub(4)
        .and_then(|at| u32_at(bytes, at))
        // A file cut inside the block still has its thumbnail.
        .unwrap_or(0);
    Ok(Head {
        width,
        height,
        layers_at,
        layers,
    })
}

/// The thumbnail PhotoFiltre keeps, as a picture.
pub(super) fn thumbnail(bytes: &[u8]) -> Result<(DynamicImage, bool), ForensicsError> {
    head(bytes)?;
    let mut r = Reader {
        bytes,
        at: THUMBNAIL_AT + 14,
    };
    let compressed = r.u32().ok_or_else(|| err("miniature tronquée"))? != 0;
    let width = r.u32().ok_or_else(|| err("miniature tronquée"))?;
    let height = r.u32().ok_or_else(|| err("miniature tronquée"))?;
    let p = pixels(&mut r, width, height, compressed)?;
    picture(width, height, p)
}

/// The picture of the file: its `Preview` layer, else its first layer of the
/// picture's size, `(picture, partial)`.
pub(super) fn composite(bytes: &[u8]) -> Result<(DynamicImage, bool), ForensicsError> {
    let head = head(bytes)?;
    let mut r = Reader {
        bytes,
        at: head.layers_at,
    };
    // Layers are read in turn: the first that is a whole picture wins. A
    // bound on the count: a damaged one must not make a long walk.
    for _ in 0..head.layers.min(64) {
        let name_len = r.u32().ok_or_else(|| err("calque tronqué"))? as usize;
        if name_len > 255 {
            break;
        }
        let name = r.take(name_len).ok_or_else(|| err("calque tronqué"))?;
        let record = r.take(RECORD).ok_or_else(|| err("calque tronqué"))?;
        let compressed = record[37] != 0;
        let width = u32::from_le_bytes([record[38], record[39], record[40], record[41]]);
        let height = u32::from_le_bytes([record[42], record[43], record[44], record[45]]);
        let preview = name == b"Preview";
        let whole = width == head.width && height == head.height;
        if width == 0 || height == 0 {
            // A layer with no picture (a text, a selection): its trailer, on.
            r.take(64).ok_or_else(|| err("calque tronqué"))?;
            continue;
        }
        if preview || whole {
            let p = pixels(&mut r, width, height, compressed)?;
            return picture(width, height, p);
        }
        // Another size: skipped over (its pixels, then its trailer).
        let p = pixels(&mut r, width, height, compressed)?;
        drop(p);
        r.take(64).ok_or_else(|| err("calque tronqué"))?;
    }
    Err(err("aucun calque de la taille de l'image"))
}
