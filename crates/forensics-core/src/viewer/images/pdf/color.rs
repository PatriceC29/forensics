//! Color spaces (ISO 32000-1 §8.6) to sRGB: device spaces, ICC-based ones
//! by their component count (no color management: a viewer, not a proof),
//! calibrated and Lab, indexed, Separation/DeviceN through their tint
//! transform, and Pattern.

use std::rc::Rc;

use super::document::Doc;
use super::function::Function;
use super::object::{Dict, Obj};

/// Nesting of base color spaces at most.
const MAX_DEPTH: usize = 8;

#[derive(Debug, Clone)]
pub(super) enum ColorSpace {
    Gray,
    Rgb,
    Cmyk,
    Lab {
        white: [f32; 3],
        range: [f32; 4],
    },
    Indexed {
        base: Rc<ColorSpace>,
        hival: usize,
        lookup: Rc<Vec<u8>>,
    },
    /// Separation (one ink) or DeviceN: `n` tints through `tint`.
    Tinted {
        n: usize,
        alt: Rc<ColorSpace>,
        tint: Option<Rc<Function>>,
        none: bool,
    },
    /// A pattern, colored by its own content (or uncolored: `under`).
    Pattern(Option<Rc<ColorSpace>>),
}

impl ColorSpace {
    pub fn components(&self) -> usize {
        match self {
            ColorSpace::Gray | ColorSpace::Indexed { .. } => 1,
            ColorSpace::Rgb | ColorSpace::Lab { .. } => 3,
            ColorSpace::Cmyk => 4,
            ColorSpace::Tinted { n, .. } => *n,
            ColorSpace::Pattern(under) => under.as_ref().map_or(0, |u| u.components()),
        }
    }

    /// The initial color (all zeros, or the maximum of a tint).
    pub fn initial(&self) -> Vec<f32> {
        match self {
            ColorSpace::Cmyk => vec![0.0, 0.0, 0.0, 1.0],
            ColorSpace::Tinted { n, .. } => vec![1.0; *n],
            ColorSpace::Lab { .. } => vec![0.0, 0.0, 0.0],
            cs => vec![0.0; cs.components()],
        }
    }

    /// The default decode range of image samples, per component.
    pub fn decode_range(&self, bpc: u32) -> Vec<(f32, f32)> {
        match self {
            ColorSpace::Indexed { .. } => vec![(0.0, ((1u32 << bpc.min(16)) - 1) as f32)],
            ColorSpace::Lab { range, .. } => {
                vec![(0.0, 100.0), (range[0], range[1]), (range[2], range[3])]
            }
            cs => vec![(0.0, 1.0); cs.components()],
        }
    }

    /// Separation `/None`: an ink that marks nothing.
    pub fn paints_nothing(&self) -> bool {
        matches!(self, ColorSpace::Tinted { none: true, .. })
    }

    /// sRGB (0..1) of `c`.
    pub fn rgb(&self, c: &[f32]) -> [f32; 3] {
        let at = |i: usize| c.get(i).copied().unwrap_or(0.0).clamp(0.0, 1.0);
        match self {
            ColorSpace::Gray => [at(0); 3],
            ColorSpace::Rgb => [at(0), at(1), at(2)],
            ColorSpace::Cmyk => cmyk(at(0), at(1), at(2), at(3)),
            ColorSpace::Lab { white, .. } => lab(
                c.first().copied().unwrap_or(0.0),
                c.get(1).copied().unwrap_or(0.0),
                c.get(2).copied().unwrap_or(0.0),
                *white,
            ),
            ColorSpace::Indexed {
                base,
                hival,
                lookup,
            } => {
                let i = (c.first().copied().unwrap_or(0.0).round().max(0.0) as usize).min(*hival);
                let n = base.components();
                let comps: Vec<f32> = (0..n)
                    .map(|k| f32::from(lookup.get(i * n + k).copied().unwrap_or(0)) / 255.0)
                    .collect();
                // A Lab base's lookup bytes map onto its ranges.
                let comps = match &**base {
                    ColorSpace::Lab { range, .. } => vec![
                        comps[0] * 100.0,
                        range[0] + comps[1] * (range[1] - range[0]),
                        range[2] + comps[2] * (range[3] - range[2]),
                    ],
                    _ => comps,
                };
                base.rgb(&comps)
            }
            ColorSpace::Tinted { alt, tint, .. } => {
                let mut out = Vec::new();
                match tint {
                    Some(f) => f.eval(c, &mut out),
                    None => out = vec![0.0; alt.components()],
                }
                alt.rgb(&out)
            }
            ColorSpace::Pattern(Some(under)) => under.rgb(c),
            ColorSpace::Pattern(None) => [0.0; 3],
        }
    }

    pub fn parse(doc: &Doc, o: &Obj, resources: &Dict) -> Option<ColorSpace> {
        Self::parse_at(doc, o, resources, 0)
    }

    fn parse_at(doc: &Doc, o: &Obj, resources: &Dict, depth: usize) -> Option<ColorSpace> {
        if depth > MAX_DEPTH {
            return None;
        }
        let o = doc.resolve(o);
        match &o {
            Obj::Name(n) => match &n[..] {
                b"DeviceGray" | b"G" | b"CalGray" => Some(ColorSpace::Gray),
                b"DeviceRGB" | b"RGB" | b"CalRGB" => Some(ColorSpace::Rgb),
                b"DeviceCMYK" | b"CMYK" => Some(ColorSpace::Cmyk),
                b"Pattern" => Some(ColorSpace::Pattern(None)),
                b"Indexed" | b"I" => None,
                // A named resource.
                _ => {
                    let spaces = doc.dict_in(resources, b"ColorSpace")?;
                    let named = spaces.get(n)?.clone();
                    Self::parse_at(doc, &named, resources, depth + 1)
                }
            },
            Obj::Array(a) => {
                let kind = doc.resolve(a.first()?);
                let kind = kind.as_name()?;
                let arg = |i: usize| a.get(i).map_or(Obj::Null, |x| doc.resolve(x));
                match kind {
                    b"DeviceGray" | b"CalGray" | b"G" => Some(ColorSpace::Gray),
                    b"DeviceRGB" | b"CalRGB" | b"RGB" => Some(ColorSpace::Rgb),
                    b"DeviceCMYK" | b"CMYK" => Some(ColorSpace::Cmyk),
                    b"Lab" => {
                        let d = arg(1).as_dict().cloned().unwrap_or_default();
                        let w: Vec<f32> = doc
                            .get_in(&d, b"WhitePoint")
                            .as_array()
                            .map(|a| a.iter().map(|x| x.as_f32().unwrap_or(1.0)).collect())
                            .unwrap_or_default();
                        let r: Vec<f32> = doc
                            .get_in(&d, b"Range")
                            .as_array()
                            .map(|a| a.iter().map(|x| x.as_f32().unwrap_or(0.0)).collect())
                            .unwrap_or_default();
                        Some(ColorSpace::Lab {
                            white: [
                                w.first().copied().unwrap_or(0.9505),
                                w.get(1).copied().unwrap_or(1.0),
                                w.get(2).copied().unwrap_or(1.089),
                            ],
                            range: if r.len() == 4 {
                                [r[0], r[1], r[2], r[3]]
                            } else {
                                [-100.0, 100.0, -100.0, 100.0]
                            },
                        })
                    }
                    b"ICCBased" => {
                        let s = arg(1);
                        let d = s.as_dict().cloned().unwrap_or_default();
                        if let Some(alt) = d.get(b"Alternate") {
                            if let Some(cs) = Self::parse_at(doc, alt, resources, depth + 1) {
                                return Some(cs);
                            }
                        }
                        Some(match doc.get_in(&d, b"N").as_int() {
                            Some(1) => ColorSpace::Gray,
                            Some(4) => ColorSpace::Cmyk,
                            _ => ColorSpace::Rgb,
                        })
                    }
                    b"Indexed" | b"I" => {
                        let base = Self::parse_at(doc, a.get(1)?, resources, depth + 1)?;
                        let hival = arg(2).as_int().unwrap_or(0).clamp(0, 255) as usize;
                        let lookup = match arg(3) {
                            Obj::Str(s) => (*s).clone(),
                            Obj::Stream(s) => super::filters::decode(doc, &s)
                                .map(|(d, _)| d)
                                .unwrap_or_default(),
                            _ => Vec::new(),
                        };
                        Some(ColorSpace::Indexed {
                            base: Rc::new(base),
                            hival,
                            lookup: Rc::new(lookup),
                        })
                    }
                    b"Separation" | b"DeviceN" => {
                        let n = if kind == b"Separation" {
                            1
                        } else {
                            arg(1).as_array().map_or(1, <[Obj]>::len)
                        };
                        let none = kind == b"Separation" && arg(1).as_name() == Some(b"None");
                        let alt = Self::parse_at(doc, a.get(2)?, resources, depth + 1)
                            .unwrap_or(ColorSpace::Gray);
                        let tint = a.get(3).and_then(|f| Function::parse(doc, f)).map(Rc::new);
                        Some(ColorSpace::Tinted {
                            n,
                            alt: Rc::new(alt),
                            tint,
                            none,
                        })
                    }
                    b"Pattern" => Some(ColorSpace::Pattern(
                        a.get(1)
                            .and_then(|u| Self::parse_at(doc, u, resources, depth + 1))
                            .map(Rc::new),
                    )),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Samples per axis of the CMYK table.
const GRID: usize = 9;

/// Device CMYK to sRGB through a table sampled from a coated printing
/// profile (`assets/cmyk_to_srgb.bin`: SWOP 2006 Coated #3, relative
/// colorimetric; made available by IDEAlliance with permission of X-Rite,
/// "may be used, embedded, exchanged, and shared without restriction"),
/// interpolated -- what a print-oriented file looks like on screen,
/// instead of raw inks.
pub(in super::super) fn cmyk(c: f32, m: f32, y: f32, k: f32) -> [f32; 3] {
    static TABLE: &[u8] = include_bytes!("../../../../assets/cmyk_to_srgb.bin");
    let g = (GRID - 1) as f32;
    let pos = [c, m, y, k].map(|v| v.clamp(0.0, 1.0) * g);
    let lo = pos.map(|p| (p.floor() as usize).min(GRID - 2));
    let fr: [f32; 4] = std::array::from_fn(|i| pos[i] - lo[i] as f32);
    let mut out = [0f32; 3];
    for corner in 0..16usize {
        let mut w = 1.0;
        let mut idx = 0usize;
        for i in 0..4 {
            let up = corner >> i & 1;
            w *= if up == 1 { fr[i] } else { 1.0 - fr[i] };
            idx = idx * GRID + lo[i] + up;
        }
        if w == 0.0 {
            continue;
        }
        for (ch, o) in out.iter_mut().enumerate() {
            *o += w * f32::from(TABLE.get(idx * 3 + ch).copied().unwrap_or(0)) / 255.0;
        }
    }
    out
}

fn lab(l: f32, a: f32, b: f32, white: [f32; 3]) -> [f32; 3] {
    let fy = (l + 16.0) / 116.0;
    let fx = fy + a / 500.0;
    let fz = fy - b / 200.0;
    let g = |t: f32| {
        if t > 6.0 / 29.0 {
            t * t * t
        } else {
            3.0 * (6.0f32 / 29.0).powi(2) * (t - 4.0 / 29.0)
        }
    };
    let (x, y, z) = (white[0] * g(fx), white[1] * g(fy), white[2] * g(fz));
    let r = 3.2406 * x - 1.5372 * y - 0.4986 * z;
    let gg = -0.9689 * x + 1.8758 * y + 0.0415 * z;
    let bb = 0.0557 * x - 0.2040 * y + 1.0570 * z;
    let gamma = |v: f32| {
        let v = v.clamp(0.0, 1.0);
        if v <= 0.003_130_8 {
            12.92 * v
        } else {
            1.055 * v.powf(1.0 / 2.4) - 0.055
        }
    };
    [gamma(r), gamma(gg), gamma(bb)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmyk_table() {
        let to8 = |v: [f32; 3]| v.map(|x| (x * 255.0).round() as i32);
        assert_eq!(to8(cmyk(0.0, 0.0, 0.0, 0.0)), [255, 255, 255]);
        let black = to8(cmyk(0.0, 0.0, 0.0, 1.0));
        assert!(black.iter().all(|&v| v < 70), "{black:?}");
        let cyan = to8(cmyk(1.0, 0.0, 0.0, 0.0));
        assert!(cyan[0] < 40 && cyan[2] > 200, "{cyan:?}");
    }

    /// Builds `assets/cmyk_to_srgb.bin` from an ICC v2 CMYK output profile
    /// (`FORENSICS_CMYK_PROFILE`): its `A2B1` lut16 (CMYK to Lab D50)
    /// sampled on the grid, then Lab to sRGB (Bradford D50 to D65).
    #[test]
    #[ignore]
    fn build_cmyk_table() {
        let Ok(path) = std::env::var("FORENSICS_CMYK_PROFILE") else {
            return;
        };
        let d = std::fs::read(path).unwrap();
        let be16 = |o: usize| u16::from_be_bytes([d[o], d[o + 1]]);
        let be32 = |o: usize| u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) as usize;
        let n = be32(128);
        let tag = (0..n)
            .map(|i| 132 + 12 * i)
            .find(|&t| &d[t..t + 4] == b"A2B1")
            .expect("A2B1");
        let at = be32(tag + 4);
        assert_eq!(&d[at..at + 4], b"mft2");
        let (inputs, outputs, points) =
            (d[at + 8] as usize, d[at + 9] as usize, d[at + 10] as usize);
        assert_eq!((inputs, outputs), (4, 3));
        let (n_in, n_out) = (be16(at + 48) as usize, be16(at + 50) as usize);
        let in_tables = at + 52;
        let clut = in_tables + 2 * n_in * inputs;
        let out_tables = clut + 2 * points.pow(4) * outputs;
        let curve = |base: usize, n: usize, ch: usize, x: f64| {
            let t = x.clamp(0.0, 1.0) * (n - 1) as f64;
            let i = (t.floor() as usize).min(n - 2);
            let f = t - i as f64;
            let v = |k: usize| f64::from(be16(base + 2 * (ch * n + k))) / 65535.0;
            v(i) * (1.0 - f) + v(i + 1) * f
        };
        let lab = |cmyk: [f64; 4]| -> [f64; 3] {
            let x: Vec<f64> = (0..4)
                .map(|ch| curve(in_tables, n_in, ch, cmyk[ch]) * (points - 1) as f64)
                .collect();
            let lo: Vec<usize> = x
                .iter()
                .map(|&v| (v.floor() as usize).min(points - 2))
                .collect();
            let mut acc = [0f64; 3];
            for corner in 0..16usize {
                let mut w = 1.0;
                let mut idx = 0;
                for i in 0..4 {
                    let up = corner >> (3 - i) & 1;
                    let f = x[i] - lo[i] as f64;
                    w *= if up == 1 { f } else { 1.0 - f };
                    idx = idx * points + lo[i] + up;
                }
                for (o, a) in acc.iter_mut().enumerate() {
                    *a += w * f64::from(be16(clut + 2 * (idx * outputs + o))) / 65535.0;
                }
            }
            let v: Vec<f64> = (0..3)
                .map(|o| curve(out_tables, n_out, o, acc[o]))
                .collect();
            // ICC v2 16-bit Lab: L 0..0xFF00 is 0..100, a/b 0x8000 is 0.
            [
                v[0] * 65535.0 / 65280.0 * 100.0,
                v[1] * 65535.0 / 256.0 - 128.0,
                v[2] * 65535.0 / 256.0 - 128.0,
            ]
        };
        let srgb = |l: [f64; 3]| -> [u8; 3] {
            let fy = (l[0] + 16.0) / 116.0;
            let (fx, fz) = (fy + l[1] / 500.0, fy - l[2] / 200.0);
            let g = |t: f64| {
                if t > 6.0 / 29.0 {
                    t * t * t
                } else {
                    3.0 * (6.0f64 / 29.0).powi(2) * (t - 4.0 / 29.0)
                }
            };
            let (x, y, z) = (0.9642 * g(fx), g(fy), 0.8249 * g(fz));
            // Bradford D50 to D65.
            let (x, y, z) = (
                0.9555766 * x - 0.0230393 * y + 0.0631636 * z,
                -0.0282895 * x + 1.0099416 * y + 0.0210077 * z,
                0.0122982 * x - 0.0204830 * y + 1.3299098 * z,
            );
            let rgb = [
                3.2404542 * x - 1.5371385 * y - 0.4985314 * z,
                -0.9692660 * x + 1.8760108 * y + 0.0415560 * z,
                0.0556434 * x - 0.2040259 * y + 1.0572252 * z,
            ];
            rgb.map(|v| {
                let v = v.clamp(0.0, 1.0);
                let s = if v <= 0.0031308 {
                    12.92 * v
                } else {
                    1.055 * v.powf(1.0 / 2.4) - 0.055
                };
                (s * 255.0).round() as u8
            })
        };
        let mut out = Vec::new();
        for c in 0..GRID {
            for m in 0..GRID {
                for y in 0..GRID {
                    for k in 0..GRID {
                        let v = [c, m, y, k].map(|i| i as f64 / (GRID - 1) as f64);
                        out.extend_from_slice(&srgb(lab(v)));
                    }
                }
            }
        }
        std::fs::write(
            concat!(env!("CARGO_MANIFEST_DIR"), "/assets/cmyk_to_srgb.bin"),
            out,
        )
        .unwrap();
    }
}
