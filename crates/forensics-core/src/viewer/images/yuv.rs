//! Y'CbCr planes (what AV1 and HEVC decode to) to RGB, for any bit depth
//! and chroma layout -- ITU-T H.273's matrix coefficients and range.

use ::image::{GrayImage, ImageBuffer, Rgb, RgbImage};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Layout {
    Mono,
    I420,
    I422,
    I444,
}

impl Layout {
    pub(super) fn chroma_size(self, width: usize, height: usize) -> (usize, usize) {
        match self {
            Layout::Mono => (0, 0),
            Layout::I420 => (width.div_ceil(2), height.div_ceil(2)),
            Layout::I422 => (width.div_ceil(2), height),
            Layout::I444 => (width, height),
        }
    }
}

/// Decoded planes: Y, then Cb and Cr (empty for `Mono`), one `u16` per
/// sample whatever the depth.
#[derive(Debug, Clone)]
pub(super) struct Yuv {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub layout: Layout,
    pub planes: [Vec<u16>; 3],
    /// H.273 matrix coefficients (`2`: unspecified).
    pub matrix: u16,
    pub full_range: bool,
}

/// `(Kr, Kb)` of an H.273 matrix; BT.601 when unspecified or unknown.
fn coefficients(matrix: u16) -> (f32, f32) {
    match matrix {
        1 => (0.2126, 0.0722),      // BT.709
        4 => (0.30, 0.11),          // FCC
        7 => (0.212, 0.087),        // SMPTE 240M
        9 | 10 => (0.2627, 0.0593), // BT.2020
        _ => (0.299, 0.114),        // BT.601 (5, 6, unspecified)
    }
}

impl Yuv {
    /// The picture in 8-bit RGB. `colr` (from the container) wins over the
    /// bitstream's own color description when given.
    pub(super) fn to_rgb(&self, colr: Option<(u16, bool)>) -> RgbImage {
        let (matrix, full) = colr.unwrap_or((self.matrix, self.full_range));
        let max = f32::from((1u16 << self.bit_depth.min(16)) - 1);
        let scale = f32::from(1u16 << self.bit_depth.saturating_sub(8).min(8));
        let (y_off, y_range, c_range) = if full {
            (0.0, max, max)
        } else {
            (16.0 * scale, 219.0 * scale, 224.0 * scale)
        };
        let mid = f32::from(1u16 << (self.bit_depth.saturating_sub(1)).min(15));
        let (kr, kb) = coefficients(matrix);
        let kg = 1.0 - kr - kb;
        let (w, h) = (self.width as usize, self.height as usize);
        let sample = |plane: &Vec<u16>, i: usize| f32::from(plane.get(i).copied().unwrap_or(0));
        let to8 = |v: f32| (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
        let (cw, ch) = self.layout.chroma_size(w, h);
        // Chroma at a pixel: bilinear between the subsampled samples
        // (centered siting), not the nearest one -- no color staircase on
        // edges.
        let (sx, sy) = match self.layout {
            Layout::I420 => (2.0, 2.0),
            Layout::I422 => (2.0, 1.0),
            _ => (1.0, 1.0),
        };
        let chroma = |plane: &Vec<u16>, x: usize, y: usize| -> f32 {
            if sx == 1.0 && sy == 1.0 {
                return sample(plane, y * cw + x);
            }
            let fx = ((x as f32 + 0.5) / sx - 0.5).max(0.0);
            let fy = ((y as f32 + 0.5) / sy - 0.5).max(0.0);
            let (x0, y0) = ((fx as usize).min(cw - 1), (fy as usize).min(ch - 1));
            let (x1, y1) = ((x0 + 1).min(cw - 1), (y0 + 1).min(ch - 1));
            let (tx, ty) = (fx - x0 as f32, fy - y0 as f32);
            let top = sample(plane, y0 * cw + x0) * (1.0 - tx) + sample(plane, y0 * cw + x1) * tx;
            let bottom =
                sample(plane, y1 * cw + x0) * (1.0 - tx) + sample(plane, y1 * cw + x1) * tx;
            top * (1.0 - ty) + bottom * ty
        };
        ImageBuffer::from_fn(self.width, self.height, |x, y| {
            let (x, y) = (x as usize, y as usize);
            let luma = (sample(&self.planes[0], y * w + x) - y_off) / y_range;
            if self.layout == Layout::Mono || cw == 0 || ch == 0 {
                let g = to8(luma);
                return Rgb([g, g, g]);
            }
            let (u, v) = (chroma(&self.planes[1], x, y), chroma(&self.planes[2], x, y));
            if matrix == 0 {
                // Identity: the planes are G, B, R themselves.
                let raw = |s: f32| (s - y_off) / y_range;
                return Rgb([to8(raw(v)), to8(luma), to8(raw(u))]);
            }
            let cb = (u - mid) / c_range;
            let cr = (v - mid) / c_range;
            let r = luma + 2.0 * (1.0 - kr) * cr;
            let b = luma + 2.0 * (1.0 - kb) * cb;
            let g = (luma - kr * r - kb * b) / kg;
            Rgb([to8(r), to8(g), to8(b)])
        })
    }

    /// The luma plane as an 8-bit alpha mask.
    pub(super) fn to_alpha(&self) -> GrayImage {
        let max = f32::from((1u16 << self.bit_depth.min(16)) - 1);
        let scale = f32::from(1u16 << self.bit_depth.saturating_sub(8).min(8));
        let (off, range) = if self.full_range {
            (0.0, max)
        } else {
            (16.0 * scale, 219.0 * scale)
        };
        let w = self.width as usize;
        ImageBuffer::from_fn(self.width, self.height, |x, y| {
            let v = f32::from(
                self.planes[0]
                    .get(y as usize * w + x as usize)
                    .copied()
                    .unwrap_or(0),
            );
            ::image::Luma([(((v - off) / range).clamp(0.0, 1.0) * 255.0 + 0.5) as u8])
        })
    }
}
