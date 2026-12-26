//! Photoshop (PSD/PSB): the composite ("merged") image stored after the
//! layers -- what Photoshop writes for other programs with "Maximize
//! compatibility", its default -- and, failing that, the JPEG thumbnail of
//! its image resources. Hand-written from Adobe's published "Photoshop File
//! Formats Specification": header, color-mode data, image resources, layer
//! and mask section (skipped), then image data -- planar, raw or PackBits,
//! 1/8/16/32 bits per sample.

use ::image::{DynamicImage, ImageBuffer};

use super::MAX_ALLOC;
use crate::error::ForensicsError;

fn err(msg: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("Photoshop : {msg}"))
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
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    /// A length-prefixed section: its bytes (cut at the file's end).
    fn section(&mut self, long: bool) -> Option<&'a [u8]> {
        let len = if long {
            self.u64()?
        } else {
            u64::from(self.u32()?)
        };
        let len = usize::try_from(len).ok()?;
        let end = self.at.saturating_add(len).min(self.bytes.len());
        let s = &self.bytes[self.at..end];
        self.at = self.at.saturating_add(len);
        Some(s)
    }
}

struct Header {
    psb: bool,
    channels: usize,
    height: usize,
    width: usize,
    depth: usize,
    mode: u16,
}

fn header(r: &mut Reader) -> Option<Header> {
    if r.take(4)? != b"8BPS" {
        return None;
    }
    let version = r.u16()?;
    r.take(6)?;
    let h = Header {
        psb: version == 2,
        channels: usize::from(r.u16()?),
        height: r.u32()? as usize,
        width: r.u32()? as usize,
        depth: usize::from(r.u16()?),
        mode: r.u16()?,
    };
    // 300 000 is the format's own limit (PSB); PSD's is 30 000.
    let sizes = 1..=300_000;
    (matches!(version, 1 | 2)
        && h.channels > 0
        && sizes.contains(&h.width)
        && sizes.contains(&h.height))
    .then_some(h)
}

/// The JPEG thumbnail of the image resources (1036, or 1033 for
/// Photoshop 4 -- its colors are BGR, close enough to show).
pub(super) fn thumbnail(bytes: &[u8]) -> Option<&[u8]> {
    let mut r = Reader { bytes, at: 0 };
    let h = header(&mut r)?;
    r.section(false)?; // color mode data
    let resources = r.section(false)?;
    let _ = h;
    let mut res = Reader {
        bytes: resources,
        at: 0,
    };
    while res.take(4)? == b"8BIM" {
        let id = res.u16()?;
        let name_len = usize::from(*res.take(1)?.first()?);
        res.take(name_len + (name_len + 1) % 2)?;
        let size = res.u32()? as usize;
        let data = res.take(size.min(resources.len()))?;
        res.take(size % 2);
        if matches!(id, 1033 | 1036) {
            return data.get(28..);
        }
    }
    None
}

/// The composite image, decoded as far as its data goes:
/// `(picture, partial)`.
pub(super) fn composite(bytes: &[u8]) -> Result<(DynamicImage, bool), ForensicsError> {
    let mut r = Reader { bytes, at: 0 };
    let h = header(&mut r).ok_or_else(|| err("en-tête invalide"))?;
    let palette = r
        .section(false)
        .ok_or_else(|| err("section de couleurs absente"))?;
    r.section(false).ok_or_else(|| err("ressources absentes"))?;
    r.section(h.psb)
        .ok_or_else(|| err("section des calques absente"))?;
    let compression = r.u16().ok_or_else(|| err("image composite absente"))?;
    // The channels the picture needs, in their order.
    let used = match h.mode {
        3 => 3.min(h.channels), // RGB
        4 => 4.min(h.channels), // CMYK
        9 => 3.min(h.channels), // Lab
        _ => 1,                 // bitmap, gray, indexed, duotone, multichannel
    };
    let sample = match h.depth {
        1 => 0, // bits, rows of (width + 7) / 8 bytes
        8 => 1,
        16 => 2,
        32 => 4,
        _ => return Err(err("profondeur non prise en charge")),
    };
    let row_bytes = if sample == 0 {
        h.width.div_ceil(8)
    } else {
        h.width * sample
    };
    let plane = row_bytes
        .checked_mul(h.height)
        .filter(|&p| {
            (p as u64)
                .checked_mul(used as u64)
                .is_some_and(|t| t <= MAX_ALLOC)
        })
        .ok_or_else(|| err("image trop grande"))?;
    let mut planes = vec![vec![0u8; plane]; used];
    let partial = match compression {
        0 => {
            let data = &bytes[r.at.min(bytes.len())..];
            let mut short = false;
            for (c, p) in planes.iter_mut().enumerate() {
                let from = (c * plane).min(data.len());
                let to = ((c + 1) * plane).min(data.len());
                p[..to - from].copy_from_slice(&data[from..to]);
                short |= to - from < plane;
            }
            short
        }
        1 => {
            // Every row's compressed length, for every channel, then rows.
            let rows = h.channels * h.height;
            let mut lengths = Vec::with_capacity(rows.min(bytes.len() / 2));
            for _ in 0..rows {
                let len = if h.psb {
                    r.u32()
                } else {
                    r.u16().map(u32::from)
                };
                match len {
                    Some(l) => lengths.push(l as usize),
                    None => break,
                }
            }
            let mut short = lengths.len() < rows;
            'planes: for (c, p) in planes.iter_mut().enumerate() {
                for y in 0..h.height {
                    let Some(&len) = lengths.get(c * h.height + y) else {
                        short = true;
                        break 'planes;
                    };
                    let Some(src) = r.take(len) else {
                        // Cut short: what's left of the file, then stop.
                        let rest = &bytes[r.at.min(bytes.len())..];
                        packbits(rest, &mut p[y * row_bytes..(y + 1) * row_bytes]);
                        short = true;
                        break 'planes;
                    };
                    short |= !packbits(src, &mut p[y * row_bytes..(y + 1) * row_bytes]);
                }
            }
            short
        }
        _ => {
            return Err(err(
                "compression ZIP de l'image composite non prise en charge",
            ))
        }
    };
    let value = |c: usize, x: usize, y: usize| -> u8 {
        let p = &planes[c];
        match sample {
            0 => {
                let bit = p[y * row_bytes + x / 8] >> (7 - x % 8) & 1;
                if bit == 1 {
                    0
                } else {
                    255
                }
            }
            1 => p[y * row_bytes + x],
            2 => p[y * row_bytes + x * 2],
            _ => {
                let at = y * row_bytes + x * 4;
                let f = f32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]]);
                (f.clamp(0.0, 1.0) * 255.0) as u8
            }
        }
    };
    let (w, ht) = (h.width as u32, h.height as u32);
    let img = match (h.mode, used) {
        (3, 3) => DynamicImage::ImageRgb8(ImageBuffer::from_fn(w, ht, |x, y| {
            let (x, y) = (x as usize, y as usize);
            ::image::Rgb([value(0, x, y), value(1, x, y), value(2, x, y)])
        })),
        (4, 4) => DynamicImage::ImageRgb8(ImageBuffer::from_fn(w, ht, |x, y| {
            // Photoshop stores CMYK inverted (255 = no ink).
            let (x, y) = (x as usize, y as usize);
            let k = u32::from(value(3, x, y));
            let ch = |c: usize| (u32::from(value(c, x, y)) * k / 255) as u8;
            ::image::Rgb([ch(0), ch(1), ch(2)])
        })),
        (9, 3) => DynamicImage::ImageRgb8(ImageBuffer::from_fn(w, ht, |x, y| {
            let (x, y) = (x as usize, y as usize);
            ::image::Rgb(lab_to_rgb(value(0, x, y), value(1, x, y), value(2, x, y)))
        })),
        (2, _) if palette.len() >= 768 => {
            DynamicImage::ImageRgb8(ImageBuffer::from_fn(w, ht, |x, y| {
                let i = usize::from(value(0, x as usize, y as usize));
                ::image::Rgb([palette[i], palette[256 + i], palette[512 + i]])
            }))
        }
        _ => DynamicImage::ImageLuma8(ImageBuffer::from_fn(w, ht, |x, y| {
            ::image::Luma([value(0, x as usize, y as usize)])
        })),
    };
    Ok((img, partial))
}

/// Unpacks one PackBits row into `out`; `false` when the data ran out or
/// overflowed the row (damage).
fn packbits(src: &[u8], out: &mut [u8]) -> bool {
    let (mut i, mut o) = (0usize, 0usize);
    while o < out.len() {
        let Some(&n) = src.get(i) else {
            return false;
        };
        i += 1;
        let n = n as i8;
        if n >= 0 {
            let count = n as usize + 1;
            let Some(run) = src.get(i..i + count) else {
                let rest = &src[i..];
                let k = rest.len().min(out.len() - o);
                out[o..o + k].copy_from_slice(&rest[..k]);
                return false;
            };
            let k = count.min(out.len() - o);
            out[o..o + k].copy_from_slice(&run[..k]);
            i += count;
            o += k;
        } else if n != -128 {
            let count = (1 - i32::from(n)) as usize;
            let Some(&b) = src.get(i) else {
                return false;
            };
            i += 1;
            let k = count.min(out.len() - o);
            out[o..o + k].fill(b);
            o += k;
        }
    }
    true
}

/// CIE L*a*b* (Photoshop's 8-bit encoding: L 0..255 for 0..100, a/b offset
/// by 128) to sRGB, D65.
fn lab_to_rgb(l: u8, a: u8, b: u8) -> [u8; 3] {
    let l = f64::from(l) * 100.0 / 255.0;
    let (a, b) = (f64::from(a) - 128.0, f64::from(b) - 128.0);
    let fy = (l + 16.0) / 116.0;
    let (fx, fz) = (fy + a / 500.0, fy - b / 200.0);
    let f = |t: f64| {
        if t > 6.0 / 29.0 {
            t * t * t
        } else {
            3.0 * (6.0f64 / 29.0).powi(2) * (t - 4.0 / 29.0)
        }
    };
    let (x, y, z) = (0.95047 * f(fx), f(fy), 1.08883 * f(fz));
    let lin = [
        3.2406 * x - 1.5372 * y - 0.4986 * z,
        -0.9689 * x + 1.8758 * y + 0.0415 * z,
        0.0557 * x - 0.2040 * y + 1.0570 * z,
    ];
    lin.map(|c| {
        let c = c.clamp(0.0, 1.0);
        let s = if c <= 0.0031308 {
            12.92 * c
        } else {
            1.055 * c.powf(1.0 / 2.4) - 0.055
        };
        (s * 255.0).round() as u8
    })
}
