//! Image XObjects and inline images (ISO 32000-1 §8.9): samples of any
//! depth through their color space and `/Decode`, JPEG (DCT) data,
//! stencil masks, color-key masks and soft masks, into an RGBA pixmap.

use resvg::tiny_skia::{Pixmap, PremultipliedColorU8};

use super::color::ColorSpace;
use super::document::Doc;
use super::filters;
use super::object::{Dict, Obj};

/// An image's sides and samples at most.
const MAX_SIDE: u64 = 32_768;
const MAX_PIXELS: u64 = 64_000_000;

pub(super) struct Decoded {
    pub pixmap: Pixmap,
    /// A stencil mask: paint with the fill color where opaque.
    pub stencil: bool,
    pub partial: bool,
}

fn size_ok(w: u64, h: u64) -> bool {
    w > 0 && h > 0 && w <= MAX_SIDE && h <= MAX_SIDE && w * h <= MAX_PIXELS
}

/// The image whose dictionary is `d` and encoded data `raw`.
pub(super) fn decode(
    doc: &Doc,
    d: &Dict,
    raw: &[u8],
    resources: &Dict,
    fill: [f32; 4],
) -> Option<Decoded> {
    let get = |long: &[u8], short: &[u8]| {
        let v = doc.get_in(d, long);
        if v == Obj::Null {
            doc.get_in(d, short)
        } else {
            v
        }
    };
    let w = get(b"Width", b"W").as_int()?.max(0) as u64;
    let h = get(b"Height", b"H").as_int()?.max(0) as u64;
    if !size_ok(w, h) {
        return None;
    }
    let (w, h) = (w as u32, h as u32);
    let stencil = get(b"ImageMask", b"IM").as_bool().unwrap_or(false);
    let stream = super::object::Stream {
        dict: d.clone(),
        raw: raw.to_vec(),
    };
    let mut dec = filters::decode_stream(doc, &stream);
    let (mut w, mut h) = (w, h);
    // A CMYK JPEG goes through the samples path, like any CMYK image: its
    // `/Decode` (not Adobe's marker) says whether the values are inverted.
    if !stencil && matches!(&dec.codec, Some((n, _)) if &n[..] == b"DCTDecode" || &n[..] == b"DCT")
    {
        let cs = ColorSpace::parse(doc, &get(b"ColorSpace", b"CS"), resources);
        if cs.is_some_and(|c| c.components() == 4) {
            if let Some((samples, jw, jh)) = crate::viewer::images::recover::jpeg_cmyk(&dec.data) {
                dec.data = samples;
                dec.codec = None;
                (w, h) = (jw, jh);
            }
        }
    }
    let mut partial = dec.partial;
    let decode_arr: Vec<f32> = get(b"Decode", b"D")
        .as_array()
        .map(|a| a.iter().map(|x| x.as_f32().unwrap_or(0.0)).collect())
        .unwrap_or_default();
    let mut pixmap = Pixmap::new(w, h)?;
    if stencil {
        if dec.codec.is_some() {
            return None;
        }
        // 1 bit: 0 paints (unless /Decode [1 0]).
        let invert = decode_arr.first().copied().unwrap_or(0.0) > 0.5;
        let row = (w as usize).div_ceil(8);
        let [r, g, b, a] = fill;
        let color = PremultipliedColorU8::from_rgba(
            (r * a * 255.0) as u8,
            (g * a * 255.0) as u8,
            (b * a * 255.0) as u8,
            (a * 255.0) as u8,
        )?;
        let pixels = pixmap.pixels_mut();
        for y in 0..h as usize {
            for x in 0..w as usize {
                let byte = dec.data.get(y * row + x / 8).copied();
                if byte.is_none() {
                    partial = true;
                }
                let bit = byte.unwrap_or(0xFF) >> (7 - x % 8) & 1 == 1;
                if bit == invert {
                    pixels[y * w as usize + x] = color;
                }
            }
        }
        return Some(Decoded {
            pixmap,
            stencil: true,
            partial,
        });
    }
    let cs_obj = get(b"ColorSpace", b"CS");
    let bpc = get(b"BitsPerComponent", b"BPC")
        .as_int()
        .unwrap_or(8)
        .clamp(1, 16) as u32;
    let rgba: Vec<[u8; 4]> = match &dec.codec {
        Some((name, _)) if &name[..] == b"DCTDecode" || &name[..] == b"DCT" => {
            let (img, cut) = crate::viewer::images::recover::jpeg(&dec.data).ok()?;
            partial |= cut;
            let img = img.to_rgba8();
            if img.width() != w || img.height() != h {
                // Trust the JPEG's own size.
                pixmap = Pixmap::new(img.width(), img.height())?;
            }
            // Adobe's CMYK JPEGs come inverted; zune-jpeg converts to RGB.
            img.pixels().map(|p| p.0).collect()
        }
        Some(_) => return None,
        None => {
            let cs = ColorSpace::parse(doc, &cs_obj, resources).unwrap_or(ColorSpace::Gray);
            let n = cs.components().max(1);
            let ranges: Vec<(f32, f32)> = if decode_arr.len() >= 2 * n {
                decode_arr.chunks(2).map(|p| (p[0], p[1])).collect()
            } else {
                cs.decode_range(bpc)
            };
            let max = ((1u32 << bpc) - 1) as f32;
            let row_bits = w as usize * n * bpc as usize;
            let row_bytes = row_bits.div_ceil(8);
            if dec.data.len() < row_bytes * h as usize {
                partial = true;
            }
            let sample = |bit: usize| -> u32 {
                let data = &dec.data;
                match bpc {
                    8 => u32::from(data.get(bit / 8).copied().unwrap_or(0)),
                    16 => {
                        let i = bit / 8;
                        u32::from(data.get(i).copied().unwrap_or(0)) << 8
                            | u32::from(data.get(i + 1).copied().unwrap_or(0))
                    }
                    _ => {
                        let byte = data.get(bit / 8).copied().unwrap_or(0);
                        u32::from(byte >> (8 - bpc - (bit % 8) as u32)) & ((1 << bpc) - 1)
                    }
                }
            };
            // A cache of single-component colors (indexed and gray images).
            let mut lut: Vec<Option<[u8; 4]>> = if n == 1 && bpc <= 8 {
                vec![None; 256]
            } else {
                Vec::new()
            };
            let mut comps = vec![0f32; n];
            let mut out = Vec::with_capacity((w * h) as usize);
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let base = y * row_bytes * 8 + x * n * bpc as usize;
                    if !lut.is_empty() {
                        let s = sample(base) as usize;
                        if let Some(c) = lut[s] {
                            out.push(c);
                            continue;
                        }
                        let (d0, d1) = ranges[0];
                        let v = d0 + s as f32 * (d1 - d0) / max;
                        let rgb = cs.rgb(&[v]);
                        let c = [to8(rgb[0]), to8(rgb[1]), to8(rgb[2]), 255];
                        lut[s] = Some(c);
                        out.push(c);
                        continue;
                    }
                    for (k, c) in comps.iter_mut().enumerate() {
                        let s = sample(base + k * bpc as usize) as f32;
                        let (d0, d1) = ranges.get(k).copied().unwrap_or((0.0, 1.0));
                        *c = d0 + s * (d1 - d0) / max;
                    }
                    let rgb = cs.rgb(&comps);
                    out.push([to8(rgb[0]), to8(rgb[1]), to8(rgb[2]), 255]);
                }
            }
            // A color-key mask: samples in the ranges are transparent.
            if let Obj::Array(key) = get(b"Mask", b"Mask") {
                let key: Vec<u32> = key
                    .iter()
                    .map(|o| o.as_int().unwrap_or(0).max(0) as u32)
                    .collect();
                if key.len() >= 2 * n {
                    for y in 0..h as usize {
                        for x in 0..w as usize {
                            let base = y * row_bytes * 8 + x * n * bpc as usize;
                            if (0..n).all(|k| {
                                let s = sample(base + k * bpc as usize);
                                s >= key[2 * k] && s <= key[2 * k + 1]
                            }) {
                                out[y * w as usize + x][3] = 0;
                            }
                        }
                    }
                }
            }
            out
        }
    };
    // Soft mask, or a stencil `/Mask`: the alpha channel.
    let alpha = match doc.get_in(d, b"SMask") {
        Obj::Stream(s) => mask_alpha(doc, &s.dict, &s.raw, false),
        _ => match doc.get_in(d, b"Mask") {
            Obj::Stream(s) => mask_alpha(doc, &s.dict, &s.raw, true),
            _ => None,
        },
    };
    let (pw, ph) = (pixmap.width(), pixmap.height());
    let pixels = pixmap.pixels_mut();
    for (i, px) in pixels.iter_mut().enumerate() {
        let [r, g, b, mut a] = rgba.get(i).copied().unwrap_or([0, 0, 0, 255]);
        if let Some((aw, ah, alpha)) = &alpha {
            // Sampled to this image's grid.
            let (x, y) = (i as u32 % pw, i as u32 / pw);
            let (ax, ay) = (
                (u64::from(x) * u64::from(*aw) / u64::from(pw)) as usize,
                (u64::from(y) * u64::from(*ah) / u64::from(ph)) as usize,
            );
            a = ((u32::from(a)
                * u32::from(alpha.get(ay * *aw as usize + ax).copied().unwrap_or(255)))
                / 255) as u8;
        }
        let pm = |c: u8| ((u32::from(c) * u32::from(a) + 127) / 255) as u8;
        *px = PremultipliedColorU8::from_rgba(pm(r), pm(g), pm(b), a)
            .unwrap_or(PremultipliedColorU8::TRANSPARENT);
    }
    Some(Decoded {
        pixmap,
        stencil: false,
        partial,
    })
}

fn to8(v: f32) -> u8 {
    (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8
}

/// A mask image's alpha: a soft mask's gray samples, or a stencil's bits
/// (1 = masked out, unless decoded the other way).
fn mask_alpha(doc: &Doc, d: &Dict, raw: &[u8], stencil: bool) -> Option<(u32, u32, Vec<u8>)> {
    let w = doc.get_in(d, b"Width").as_int()?.max(0) as u64;
    let h = doc.get_in(d, b"Height").as_int()?.max(0) as u64;
    if !size_ok(w, h) {
        return None;
    }
    let stream = super::object::Stream {
        dict: d.clone(),
        raw: raw.to_vec(),
    };
    let dec = filters::decode_stream(doc, &stream);
    let data = match &dec.codec {
        Some((n, _)) if &n[..] == b"DCTDecode" => crate::viewer::images::recover::jpeg(&dec.data)
            .ok()?
            .0
            .to_luma8()
            .into_raw(),
        Some(_) => return None,
        None => dec.data,
    };
    let bpc = if stencil {
        1
    } else {
        doc.get_in(d, b"BitsPerComponent")
            .as_int()
            .unwrap_or(8)
            .clamp(1, 16) as u32
    };
    let decode: Vec<f32> = doc
        .get_in(d, b"Decode")
        .as_array()
        .map(|a| a.iter().map(|x| x.as_f32().unwrap_or(0.0)).collect())
        .unwrap_or_default();
    let invert = decode.first().copied().unwrap_or(0.0) > 0.5;
    let row = (w as usize * bpc as usize).div_ceil(8);
    let max = ((1u32 << bpc) - 1) as f32;
    let mut out = Vec::with_capacity((w * h) as usize);
    for y in 0..h as usize {
        for x in 0..w as usize {
            let bit = y * row * 8 + x * bpc as usize;
            let v = match bpc {
                8 => f32::from(data.get(bit / 8).copied().unwrap_or(0)) / 255.0,
                16 => f32::from(data.get(bit / 8).copied().unwrap_or(0)) / 255.0,
                _ => {
                    let byte = data.get(bit / 8).copied().unwrap_or(0);
                    f32::from((byte >> (8 - bpc as usize - bit % 8)) & ((1 << bpc) - 1) as u8) / max
                }
            };
            let v = if stencil {
                // Stencil: a 1 sample masks the image out.
                if (v > 0.5) != invert {
                    0.0
                } else {
                    1.0
                }
            } else if invert {
                1.0 - v
            } else {
                v
            };
            out.push(to8(v));
        }
    }
    Some((w as u32, h as u32, out))
}
