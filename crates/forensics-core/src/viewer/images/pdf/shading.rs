//! Shadings (ISO 32000-1 §8.7.4.5): function-based (1), axial (2) and
//! radial (3) computed per device pixel through the inverse transform;
//! free-form and lattice triangle meshes (4, 5) and Coons/tensor patches
//! (6, 7) rasterized as Gouraud triangles (patches subdivided).

use std::rc::Rc;

use resvg::tiny_skia::{Pixmap, PremultipliedColorU8, Transform};

use super::color::ColorSpace;
use super::document::Doc;
use super::filters;
use super::function::Function;
use super::object::{Dict, Obj};

/// Patch subdivision per side.
const PATCH_STEPS: usize = 12;
/// Mesh vertices at most.
const MAX_VERTICES: usize = 2_000_000;

pub(super) struct Shading {
    kind: i64,
    space: Rc<ColorSpace>,
    function: Option<Function>,
    coords: Vec<f32>,
    domain: Vec<f32>,
    extend: [bool; 2],
    matrix: Transform,
    /// Mesh triangles: (x, y, rgb) per vertex, in shading space.
    triangles: Vec<[(f32, f32, [f32; 3]); 3]>,
}

fn floats(o: &Obj) -> Vec<f32> {
    o.as_array()
        .map(|a| a.iter().map(|x| x.as_f32().unwrap_or(0.0)).collect())
        .unwrap_or_default()
}

impl Shading {
    pub fn parse(doc: &Doc, o: &Obj, resources: &Dict) -> Option<Shading> {
        let o = doc.resolve(o);
        let d = o.as_dict()?.clone();
        let kind = doc.get_in(&d, b"ShadingType").as_int()?;
        let space = Rc::new(ColorSpace::parse(
            doc,
            &doc.get_in(&d, b"ColorSpace"),
            resources,
        )?);
        let function = d.get(b"Function").and_then(|f| Function::parse(doc, f));
        let extend = doc
            .get_in(&d, b"Extend")
            .as_array()
            .map_or([false; 2], |a| {
                [
                    a.first().and_then(Obj::as_bool).unwrap_or(false),
                    a.get(1).and_then(Obj::as_bool).unwrap_or(false),
                ]
            });
        let m = floats(&doc.get_in(&d, b"Matrix"));
        let matrix = if m.len() == 6 {
            Transform::from_row(m[0], m[1], m[2], m[3], m[4], m[5])
        } else {
            Transform::identity()
        };
        let mut s = Shading {
            kind,
            space,
            function,
            coords: floats(&doc.get_in(&d, b"Coords")),
            domain: floats(&doc.get_in(&d, b"Domain")),
            extend,
            matrix,
            triangles: Vec::new(),
        };
        if (4..=7).contains(&kind) {
            let Obj::Stream(st) = &o else { return None };
            let (data, _) = filters::decode(doc, st).ok()?;
            s.read_mesh(doc, &d, &data);
        }
        Some(s)
    }

    fn color(&self, t: &[f32], out: &mut Vec<f32>) -> [f32; 3] {
        match &self.function {
            Some(f) => {
                f.eval(t, out);
                self.space.rgb(out)
            }
            None => self.space.rgb(t),
        }
    }

    /// Paints the shading into `pixmap` over the device-space rectangle
    /// `bbox` (x0, y0, x1, y1), with `ctm` from shading space to device.
    pub fn paint(&self, pixmap: &mut Pixmap, ctm: Transform, bbox: [i32; 4], alpha: f32) {
        let ctm = ctm.pre_concat(self.matrix);
        let Some(inv) = ctm.invert() else { return };
        let (w, h) = (pixmap.width() as i32, pixmap.height() as i32);
        let [x0, y0, x1, y1] = [
            bbox[0].max(0),
            bbox[1].max(0),
            bbox[2].min(w),
            bbox[3].min(h),
        ];
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let a = (alpha.clamp(0.0, 1.0) * 255.0) as u32;
        let mut put = |pixmap: &mut Pixmap, x: i32, y: i32, rgb: [f32; 3]| {
            let pm = |c: f32| ((c.clamp(0.0, 1.0) * 255.0) as u32 * a / 255) as u8;
            if let Some(c) =
                PremultipliedColorU8::from_rgba(pm(rgb[0]), pm(rgb[1]), pm(rgb[2]), a as u8)
            {
                pixmap.pixels_mut()[(y * w + x) as usize] = c;
            }
        };
        let mut scratch = Vec::new();
        match self.kind {
            1 => {
                let d = if self.domain.len() >= 4 {
                    [
                        self.domain[0],
                        self.domain[1],
                        self.domain[2],
                        self.domain[3],
                    ]
                } else {
                    [0.0, 1.0, 0.0, 1.0]
                };
                for y in y0..y1 {
                    for x in x0..x1 {
                        let mut p =
                            resvg::tiny_skia::Point::from_xy(x as f32 + 0.5, y as f32 + 0.5);
                        inv.map_points(std::slice::from_mut(&mut p));
                        if p.x < d[0] || p.x > d[1] || p.y < d[2] || p.y > d[3] {
                            continue;
                        }
                        let c = self.color(&[p.x, p.y], &mut scratch);
                        put(pixmap, x, y, c);
                    }
                }
            }
            2 | 3 => {
                let (t0, t1) = if self.domain.len() >= 2 {
                    (self.domain[0], self.domain[1])
                } else {
                    (0.0, 1.0)
                };
                // A table of colors along t.
                const N: usize = 1024;
                let lut: Vec<[f32; 3]> = (0..N)
                    .map(|i| {
                        self.color(&[t0 + (t1 - t0) * i as f32 / (N - 1) as f32], &mut scratch)
                    })
                    .collect();
                let c = &self.coords;
                if (self.kind == 2 && c.len() < 4) || (self.kind == 3 && c.len() < 6) {
                    return;
                }
                for y in y0..y1 {
                    for x in x0..x1 {
                        let mut p =
                            resvg::tiny_skia::Point::from_xy(x as f32 + 0.5, y as f32 + 0.5);
                        inv.map_points(std::slice::from_mut(&mut p));
                        let s = if self.kind == 2 {
                            axial(c, p.x, p.y)
                        } else {
                            radial(c, p.x, p.y, self.extend)
                        };
                        let Some(mut s) = s else { continue };
                        if s < 0.0 {
                            if !self.extend[0] {
                                continue;
                            }
                            s = 0.0;
                        } else if s > 1.0 {
                            if !self.extend[1] {
                                continue;
                            }
                            s = 1.0;
                        }
                        put(pixmap, x, y, lut[(s * (N - 1) as f32).round() as usize]);
                    }
                }
            }
            4..=7 => {
                for tri in &self.triangles {
                    let mut pts = [resvg::tiny_skia::Point::zero(); 3];
                    for (k, v) in tri.iter().enumerate() {
                        pts[k] = resvg::tiny_skia::Point::from_xy(v.0, v.1);
                    }
                    ctm.map_points(&mut pts);
                    gouraud(
                        pixmap,
                        [x0, y0, x1, y1],
                        &pts,
                        [tri[0].2, tri[1].2, tri[2].2],
                        &mut put,
                    );
                }
            }
            _ => {}
        }
    }

    /// Mesh shadings' vertex data.
    fn read_mesh(&mut self, doc: &Doc, d: &Dict, data: &[u8]) {
        let get = |k: &[u8]| doc.get_in(d, k).as_int().unwrap_or(0);
        let (bpc, bpcomp, bpf) = (
            get(b"BitsPerCoordinate").clamp(1, 32) as u32,
            get(b"BitsPerComponent").clamp(1, 16) as u32,
            get(b"BitsPerFlag").clamp(0, 8) as u32,
        );
        let decode = floats(&doc.get_in(d, b"Decode"));
        let ncomp = if self.function.is_some() {
            1
        } else {
            self.space.components()
        };
        if decode.len() < 4 + 2 * ncomp {
            return;
        }
        let mut bits = Bits { data, pos: 0 };
        let coord = |bits: &mut Bits, i: usize| {
            let v = bits.read(bpc) as f64;
            let max = ((1u64 << bpc) - 1) as f64;
            (decode[2 * i] as f64 + v * (decode[2 * i + 1] - decode[2 * i]) as f64 / max) as f32
        };
        let mut scratch = Vec::new();
        let mut vertex = |bits: &mut Bits, this: &Self| -> (f32, f32, [f32; 3]) {
            let x = coord(bits, 0);
            let y = coord(bits, 1);
            let comps: Vec<f32> = (0..ncomp)
                .map(|k| {
                    let v = bits.read(bpcomp) as f32;
                    let max = ((1u64 << bpcomp) - 1) as f32;
                    decode[4 + 2 * k] + v * (decode[5 + 2 * k] - decode[4 + 2 * k]) / max
                })
                .collect();
            (x, y, this.color(&comps, &mut scratch))
        };
        match self.kind {
            4 => {
                let mut prev: Vec<(f32, f32, [f32; 3])> = Vec::new();
                while bits.left() > 0 && self.triangles.len() < MAX_VERTICES {
                    let flag = bits.read(bpf);
                    let v = vertex(&mut bits, self);
                    bits.align();
                    match flag {
                        0 => {
                            prev.push(v);
                            if prev.len() == 3 {
                                self.triangles.push([prev[0], prev[1], prev[2]]);
                                prev.clear();
                            }
                        }
                        _ if self.triangles.is_empty() => break,
                        f => {
                            let last = *self.triangles.last().unwrap_or(&[v; 3]);
                            let t = if f == 1 {
                                [last[1], last[2], v]
                            } else {
                                [last[0], last[2], v]
                            };
                            self.triangles.push(t);
                        }
                    }
                }
            }
            5 => {
                let per_row = doc
                    .get_in(d, b"VerticesPerRow")
                    .as_int()
                    .unwrap_or(2)
                    .clamp(2, 1 << 20) as usize;
                let mut rows: Vec<Vec<(f32, f32, [f32; 3])>> = Vec::new();
                while bits.left() > 0 && rows.len() * per_row < MAX_VERTICES {
                    let mut row = Vec::with_capacity(per_row);
                    for _ in 0..per_row {
                        row.push(vertex(&mut bits, self));
                    }
                    bits.align();
                    rows.push(row);
                }
                for r in rows.windows(2) {
                    for i in 0..per_row - 1 {
                        self.triangles.push([r[0][i], r[0][i + 1], r[1][i]]);
                        self.triangles.push([r[0][i + 1], r[1][i + 1], r[1][i]]);
                    }
                }
            }
            _ => {
                // Coons (12 points) or tensor (16) patches.
                let npts = if self.kind == 6 { 12 } else { 16 };
                let mut prev: Option<Patch> = None;
                let mut count = 0;
                while bits.left() > 0 && count < MAX_VERTICES / 64 {
                    let flag = bits.read(bpf);
                    let (new_pts, new_cols) = if flag == 0 { (npts, 4) } else { (npts - 4, 2) };
                    let mut pts = [(0f32, 0f32); 16];
                    let mut cols = [[0f32; 3]; 4];
                    let start = if flag == 0 { 0 } else { 4 };
                    if flag != 0 {
                        let Some((pp, pc)) = prev else { break };
                        // The shared edge of the previous patch (in its
                        // boundary order: 0..12 around).
                        let edge: [usize; 4] = match flag {
                            1 => [3, 4, 5, 6],
                            2 => [6, 7, 8, 9],
                            _ => [9, 10, 11, 0],
                        };
                        let cedge: [usize; 2] = match flag {
                            1 => [1, 2],
                            2 => [2, 3],
                            _ => [3, 0],
                        };
                        for i in 0..4 {
                            pts[i] = pp[edge[i]];
                        }
                        cols[0] = pc[cedge[0]];
                        cols[1] = pc[cedge[1]];
                    }
                    for p in pts.iter_mut().skip(start).take(new_pts) {
                        *p = (coord(&mut bits, 0), coord(&mut bits, 1));
                    }
                    let cstart = 4 - new_cols;
                    for c in cols.iter_mut().skip(cstart).take(new_cols) {
                        let comps: Vec<f32> = (0..ncomp)
                            .map(|k| {
                                let v = bits.read(bpcomp) as f32;
                                let max = ((1u64 << bpcomp) - 1) as f32;
                                decode[4 + 2 * k]
                                    + v * (decode[5 + 2 * k] - decode[4 + 2 * k]) / max
                            })
                            .collect();
                        *c = self.color(&comps, &mut scratch);
                    }
                    bits.align();
                    self.patch(&pts, &cols);
                    prev = Some((pts, cols));
                    count += 1;
                }
            }
        }
    }

    /// A Coons patch (boundary points 0..12 counterclockwise from the
    /// lower left, colors at its corners 0, 3, 6, 9) into triangles.
    fn patch(&mut self, p: &[(f32, f32); 16], c: &[[f32; 3]; 4]) {
        let bez = |a: (f32, f32), b: (f32, f32), cc: (f32, f32), d: (f32, f32), t: f32| {
            let mt = 1.0 - t;
            let (k0, k1, k2, k3) = (mt * mt * mt, 3.0 * mt * mt * t, 3.0 * mt * t * t, t * t * t);
            (
                k0 * a.0 + k1 * b.0 + k2 * cc.0 + k3 * d.0,
                k0 * a.1 + k1 * b.1 + k2 * cc.1 + k3 * d.1,
            )
        };
        // Sides: D1 (u at v=0): 0,11,10,9; D2 (u at v=1): 3,4,5,6;
        // C1 (v at u=0): 0,1,2,3; C2 (v at u=1): 9,8,7,6.
        let point = |u: f32, v: f32| {
            let d1 = bez(p[0], p[11], p[10], p[9], u);
            let d2 = bez(p[3], p[4], p[5], p[6], u);
            let c1 = bez(p[0], p[1], p[2], p[3], v);
            let c2 = bez(p[9], p[8], p[7], p[6], v);
            let lerp = |a: f32, b: f32, t: f32| a + (b - a) * t;
            let x = lerp(d1.0, d2.0, v) + lerp(c1.0, c2.0, u)
                - (lerp(lerp(p[0].0, p[9].0, u), lerp(p[3].0, p[6].0, u), v));
            let y = lerp(d1.1, d2.1, v) + lerp(c1.1, c2.1, u)
                - (lerp(lerp(p[0].1, p[9].1, u), lerp(p[3].1, p[6].1, u), v));
            (x, y)
        };
        let color = |u: f32, v: f32| -> [f32; 3] {
            // Corners: c0 (u0 v0), c1 (u0 v1), c2 (u1 v1), c3 (u1 v0).
            std::array::from_fn(|k| {
                (1.0 - u) * (1.0 - v) * c[0][k]
                    + (1.0 - u) * v * c[1][k]
                    + u * v * c[2][k]
                    + u * (1.0 - v) * c[3][k]
            })
        };
        let n = PATCH_STEPS;
        let grid: Vec<Vec<(f32, f32, [f32; 3])>> = (0..=n)
            .map(|i| {
                (0..=n)
                    .map(|j| {
                        let (u, v) = (i as f32 / n as f32, j as f32 / n as f32);
                        let (x, y) = point(u, v);
                        (x, y, color(u, v))
                    })
                    .collect()
            })
            .collect();
        for i in 0..n {
            for j in 0..n {
                self.triangles
                    .push([grid[i][j], grid[i + 1][j], grid[i][j + 1]]);
                self.triangles
                    .push([grid[i + 1][j], grid[i + 1][j + 1], grid[i][j + 1]]);
            }
        }
    }
}

/// Axial: the parameter (0..1 between the endpoints) at `(x, y)`.
fn axial(c: &[f32], x: f32, y: f32) -> Option<f32> {
    let (dx, dy) = (c[2] - c[0], c[3] - c[1]);
    let len = dx * dx + dy * dy;
    if len == 0.0 {
        return None;
    }
    Some(((x - c[0]) * dx + (y - c[1]) * dy) / len)
}

/// Radial: the largest `s` whose circle (interpolated between the two)
/// passes through `(x, y)` with a non-negative radius.
fn radial(c: &[f32], x: f32, y: f32, extend: [bool; 2]) -> Option<f32> {
    let (x0, y0, r0, x1, y1, r1) = (c[0], c[1], c[2], c[3], c[4], c[5]);
    let (cdx, cdy, dr) = (x1 - x0, y1 - y0, r1 - r0);
    let (pdx, pdy) = (x - x0, y - y0);
    let a = cdx * cdx + cdy * cdy - dr * dr;
    let b = pdx * cdx + pdy * cdy + r0 * dr;
    let cc = pdx * pdx + pdy * pdy - r0 * r0;
    let candidates: Vec<f32> = if a.abs() < 1e-9 {
        if b.abs() < 1e-9 {
            return None;
        }
        vec![cc / (2.0 * b)]
    } else {
        let disc = b * b - a * cc;
        if disc < 0.0 {
            return None;
        }
        let sq = disc.sqrt();
        let (s1, s2) = ((b + sq) / a, (b - sq) / a);
        if s1 > s2 {
            vec![s1, s2]
        } else {
            vec![s2, s1]
        }
    };
    candidates
        .into_iter()
        .find(|&s| r0 + s * dr >= 0.0 && (s <= 1.0 || extend[1]) && (s >= 0.0 || extend[0]))
}

/// One Gouraud-shaded triangle (device space) into `pixmap`.
fn gouraud(
    pixmap: &mut Pixmap,
    clip: [i32; 4],
    p: &[resvg::tiny_skia::Point; 3],
    c: [[f32; 3]; 3],
    put: &mut impl FnMut(&mut Pixmap, i32, i32, [f32; 3]),
) {
    let minx = (p.iter().map(|q| q.x).fold(f32::MAX, f32::min).floor() as i32).max(clip[0]);
    let maxx = (p.iter().map(|q| q.x).fold(f32::MIN, f32::max).ceil() as i32).min(clip[2]);
    let miny = (p.iter().map(|q| q.y).fold(f32::MAX, f32::min).floor() as i32).max(clip[1]);
    let maxy = (p.iter().map(|q| q.y).fold(f32::MIN, f32::max).ceil() as i32).min(clip[3]);
    let area = (p[1].x - p[0].x) * (p[2].y - p[0].y) - (p[2].x - p[0].x) * (p[1].y - p[0].y);
    if area.abs() < 1e-6 {
        return;
    }
    for y in miny..maxy {
        for x in minx..maxx {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let w0 = ((p[1].x - px) * (p[2].y - py) - (p[2].x - px) * (p[1].y - py)) / area;
            let w1 = ((p[2].x - px) * (p[0].y - py) - (p[0].x - px) * (p[2].y - py)) / area;
            let w2 = 1.0 - w0 - w1;
            let e = -1e-4;
            if w0 < e || w1 < e || w2 < e {
                continue;
            }
            let rgb = std::array::from_fn(|k| w0 * c[0][k] + w1 * c[1][k] + w2 * c[2][k]);
            put(pixmap, x, y, rgb);
        }
    }
}

/// A patch's control points and corner colors.
type Patch = ([(f32, f32); 16], [[f32; 3]; 4]);

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Bits<'_> {
    fn left(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.pos)
    }
    fn read(&mut self, n: u32) -> u64 {
        let mut v = 0u64;
        for _ in 0..n {
            let byte = self.data.get(self.pos / 8).copied().unwrap_or(0);
            v = (v << 1) | u64::from((byte >> (7 - self.pos % 8)) & 1);
            self.pos += 1;
        }
        v
    }
    fn align(&mut self) {
        self.pos = self.pos.div_ceil(8) * 8;
    }
}
