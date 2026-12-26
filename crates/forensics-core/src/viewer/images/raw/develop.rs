//! Developing sensor data into a picture: black level and white balance,
//! demosaicing (bilinear for Bayer, same-color averaging over 5x5 for
//! X-Trans), camera-to-sRGB matrix, automatic exposure, sRGB gamma,
//! orientation. Meant for looking at evidence, not for print: no noise
//! reduction, no lens corrections, no creative tone curve.

use ::image::{DynamicImage, ImageBuffer, Rgb, RgbImage};

use super::{Cfa, Sensor};

/// Above this many visible sites, each 2x2 Bayer block becomes one pixel
/// (half size: no interpolation needed, four times less work) -- the
/// viewer reduces such a picture anyway.
const HALF_SIZE_ABOVE: usize = 30_000_000;

/// Camera RGB (white balanced) to linear sRGB for a file without its own
/// matrix: an average of current CMOS sensors (rows sum to 1: white stays
/// white).
const GENERIC_MATRIX: [[f32; 3]; 3] = [
    [1.75, -0.60, -0.15],
    [-0.20, 1.55, -0.35],
    [0.02, -0.52, 1.50],
];

/// The developed picture, and whether it was made at half size.
pub(crate) fn develop(s: &Sensor) -> (DynamicImage, bool) {
    let [left, top, w, h] = clamp_crop(s);
    let half = s.cfa != Cfa::Rgb && matches!(s.cfa, Cfa::Bayer(_)) && w * h > HALF_SIZE_ABOVE;
    let (ow, oh) = if half { (w / 2, h / 2) } else { (w, h) };
    // Normalized linear values: (raw - black) / (white - black) * wb.
    let wb_min = s.wb.iter().copied().fold(f32::INFINITY, f32::min).max(1e-6);
    let wb = s.wb.map(|m| m / wb_min);
    let scale: [f32; 3] = std::array::from_fn(|c| wb[c] / (s.white - s.black[c]).max(1.0));
    // Clipped at saturation: a channel past white is white, never a
    // color (a saturated sky turns white, not pink).
    let value = |x: usize, y: usize, c: usize| -> f32 {
        let v = f32::from(s.data[(top + y) * s.width + left + x]);
        ((v - s.black[c]) * scale[c]).clamp(0.0, 1.0)
    };
    let mut rgb = vec![[0f32; 3]; ow * oh];
    match &s.cfa {
        Cfa::Rgb => {
            for y in 0..oh {
                for x in 0..ow {
                    let i = ((top + y) * s.width + left + x) * 3;
                    rgb[y * ow + x] = std::array::from_fn(|c| {
                        ((f32::from(s.data[i + c]) - s.black[c]) * scale[c]).max(0.0)
                    });
                }
            }
        }
        _ if half => {
            for y in 0..oh {
                for x in 0..ow {
                    let mut sum = [0f32; 3];
                    let mut n = [0f32; 3];
                    for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                        let (sx, sy) = (2 * x + dx, 2 * y + dy);
                        let c = s.cfa.color(left + sx, top + sy) as usize;
                        sum[c] += value(sx, sy, c);
                        n[c] += 1.0;
                    }
                    rgb[y * ow + x] = std::array::from_fn(|c| sum[c] / n[c].max(1.0));
                }
            }
        }
        Cfa::Bayer(_) | Cfa::XTrans(_) => {
            let radius: isize = if matches!(s.cfa, Cfa::XTrans(_)) {
                2
            } else {
                1
            };
            for y in 0..oh {
                for x in 0..ow {
                    let own = s.cfa.color(left + x, top + y) as usize;
                    let mut sum = [0f32; 3];
                    let mut n = [0f32; 3];
                    for dy in -radius..=radius {
                        for dx in -radius..=radius {
                            let (sx, sy) = (x as isize + dx, y as isize + dy);
                            if sx < 0 || sy < 0 || sx as usize >= w || sy as usize >= h {
                                continue;
                            }
                            let (sx, sy) = (sx as usize, sy as usize);
                            let c = s.cfa.color(left + sx, top + sy) as usize;
                            if c == own && (dx, dy) != (0, 0) {
                                continue;
                            }
                            sum[c] += value(sx, sy, c);
                            n[c] += 1.0;
                        }
                    }
                    let mut px: [f32; 3] = std::array::from_fn(|c| sum[c] / n[c].max(1.0));
                    px[own] = value(x, y, own);
                    rgb[y * ow + x] = px;
                }
            }
        }
    }
    // Camera RGB to sRGB: the file's own matrix (DNG), else a generic one
    // typical of current CMOS sensors -- approximate color, never the
    // dull, desaturated look of no matrix at all.
    if let Some(m) = s.matrix.or(if s.cfa == Cfa::Rgb {
        None
    } else {
        Some(GENERIC_MATRIX)
    }) {
        for px in rgb.iter_mut() {
            let p = *px;
            *px = std::array::from_fn(|r| m[r][0] * p[0] + m[r][1] * p[1] + m[r][2] * p[2]);
        }
    }
    // Automatic exposure: the 99th percentile of the brightest channel
    // becomes 85 % of white (a correctly exposed RAW stays about where it is; a
    // dark one is brought up, like any RAW viewer's default).
    let mut sample: Vec<f32> = rgb
        .iter()
        .step_by((rgb.len() / 200_000).max(1))
        .map(|p| p[0].max(p[1]).max(p[2]))
        .collect();
    sample.sort_by(|a, b| a.total_cmp(b));
    let p99 = sample.get(sample.len() * 99 / 100).copied().unwrap_or(1.0);
    let median = sample.get(sample.len() / 2).copied().unwrap_or(0.18);
    let highlights = if p99 > 1e-6 { 0.85 / p99 } else { 1.0 };
    // Dark midtones (a picture with a burnt sky) may go up to one more
    // stop, toward middle gray.
    let midtones = if median > 1e-6 {
        0.18 / median
    } else {
        highlights
    };
    let gain = highlights
        .max(midtones.min(2.0 * highlights))
        .clamp(0.5, 16.0);
    let gamma = |v: f32| -> u8 {
        let v = (v * gain).clamp(0.0, 1.0);
        let s = if v <= 0.003_130_8 {
            12.92 * v
        } else {
            1.055 * v.powf(1.0 / 2.4) - 0.055
        };
        (s * 255.0 + 0.5) as u8
    };
    let img: RgbImage = ImageBuffer::from_fn(ow as u32, oh as u32, |x, y| {
        let p = rgb[y as usize * ow + x as usize];
        Rgb([gamma(p[0]), gamma(p[1]), gamma(p[2])])
    });
    let img = DynamicImage::ImageRgb8(img);
    let img = match s.orientation {
        2 => img.fliph(),
        3 => img.rotate180(),
        4 => img.flipv(),
        5 => img.rotate90().fliph(),
        6 => img.rotate90(),
        7 => img.rotate270().fliph(),
        8 => img.rotate270(),
        _ => img,
    };
    (img, half)
}

/// The visible area, kept inside the sensor and at least 2x2.
fn clamp_crop(s: &Sensor) -> [usize; 4] {
    let [l, t, w, h] = s.crop;
    let l = l.min(s.width.saturating_sub(2));
    let t = t.min(s.height.saturating_sub(2));
    [l, t, w.clamp(2, s.width - l), h.clamp(2, s.height - t)]
}

/// The matrix taking camera RGB to linear sRGB, from a DNG ColorMatrix
/// (XYZ to camera): each row of camera-from-sRGB normalized so white stays
/// white, then inverted.
pub(crate) fn camera_to_srgb(cam_xyz: [[f64; 3]; 3]) -> Option<[[f32; 3]; 3]> {
    const XYZ_RGB: [[f64; 3]; 3] = [
        [0.412_453, 0.357_580, 0.180_423],
        [0.212_671, 0.715_160, 0.072_169],
        [0.019_334, 0.119_193, 0.950_227],
    ];
    let mut cam_rgb = [[0f64; 3]; 3];
    for i in 0..3 {
        for j in 0..3 {
            cam_rgb[i][j] = (0..3).map(|k| cam_xyz[i][k] * XYZ_RGB[k][j]).sum();
        }
        let sum: f64 = cam_rgb[i].iter().sum();
        if sum.abs() < 1e-9 {
            return None;
        }
        for v in cam_rgb[i].iter_mut() {
            *v /= sum;
        }
    }
    let m = cam_rgb;
    let det = m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
        - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
        + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0]);
    if det.abs() < 1e-12 {
        return None;
    }
    let inv =
        |a: usize, b: usize, c: usize, d: usize| (m[a][b] * m[c][d] - m[a][d] * m[c][b]) / det;
    Some([
        [
            inv(1, 1, 2, 2) as f32,
            -inv(0, 1, 2, 2) as f32,
            inv(0, 1, 1, 2) as f32,
        ],
        [
            -inv(1, 0, 2, 2) as f32,
            inv(0, 0, 2, 2) as f32,
            -inv(0, 0, 1, 2) as f32,
        ],
        [
            inv(1, 0, 2, 1) as f32,
            -inv(0, 0, 2, 1) as f32,
            inv(0, 0, 1, 1) as f32,
        ],
    ])
}
