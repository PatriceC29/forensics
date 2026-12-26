//! Graphics (PLRM §4): the graphics state and its stack, paths (kept in
//! device space as PostScript defines them), painting and clipping on a
//! `tiny-skia` pixmap, coordinate systems, colors and color spaces,
//! sampled images.

use std::rc::Rc;

use resvg::tiny_skia::{
    FillRule, FilterQuality, LineCap, LineJoin, Mask, Paint, Path, PathBuilder, Pixmap,
    PixmapPaint, PremultipliedColorU8, Stroke, StrokeDash, Transform,
};

use super::interp::{err, Ctl, Handler, Interp, R};
use super::object::{Obj, PsArray};

/// An image's sides and samples at most.
const MAX_SIDE: usize = 32_768;
const MAX_PIXELS: usize = 64_000_000;

#[derive(Clone, Copy, Debug)]
pub(super) enum Seg {
    Move(f32, f32),
    Line(f32, f32),
    Curve(f32, f32, f32, f32, f32, f32),
    Close,
}

#[derive(Clone)]
pub(super) struct Gs {
    pub ctm: Transform,
    pub path: Vec<Seg>,
    pub current: Option<(f32, f32)>,
    start: Option<(f32, f32)>,
    pub clip: Option<Rc<Mask>>,
    pub space: Obj,
    pub comps: Vec<f64>,
    pub rgb: [f32; 3],
    line_width: f32,
    cap: LineCap,
    join: LineJoin,
    miter: f32,
    dash: (Vec<f32>, f32),
    flat: f64,
    pub font: Option<Obj>,
}

pub(super) struct Graphics {
    pub pixmap: Pixmap,
    pub gs: Gs,
    stack: Vec<Gs>,
    pub base: Transform,
}

impl Graphics {
    pub fn new(pixmap: Pixmap, base: Transform) -> Graphics {
        Graphics {
            pixmap,
            gs: Gs {
                ctm: base,
                path: Vec::new(),
                current: None,
                start: None,
                clip: None,
                space: Obj::Name(Rc::from("DeviceGray"), false),
                comps: vec![0.0],
                rgb: [0.0; 3],
                line_width: 1.0,
                cap: LineCap::Butt,
                join: LineJoin::Miter,
                miter: 10.0,
                dash: (Vec::new(), 0.0),
                flat: 1.0,
                font: None,
            },
            stack: Vec::new(),
            base,
        }
    }

    pub fn stack_depth(&self) -> usize {
        self.stack.len()
    }

    pub fn gsave(&mut self) {
        if self.stack.len() < 1000 {
            self.stack.push(self.gs.clone());
        }
    }

    pub fn grestore(&mut self) {
        if let Some(g) = self.stack.pop() {
            self.gs = g;
        }
    }

    pub fn restore_to(&mut self, depth: usize) {
        while self.stack.len() > depth {
            self.grestore();
        }
    }

    pub fn to_device(&self, x: f64, y: f64) -> (f32, f32) {
        let mut p = resvg::tiny_skia::Point::from_xy(x as f32, y as f32);
        self.gs.ctm.map_points(std::slice::from_mut(&mut p));
        (p.x, p.y)
    }

    pub fn to_user(&self, x: f32, y: f32) -> Option<(f64, f64)> {
        let inv = self.gs.ctm.invert()?;
        let mut p = resvg::tiny_skia::Point::from_xy(x, y);
        inv.map_points(std::slice::from_mut(&mut p));
        Some((f64::from(p.x), f64::from(p.y)))
    }

    pub fn move_to(&mut self, p: (f32, f32)) {
        // Consecutive movetos: the last one counts.
        if let Some(Seg::Move(..)) = self.gs.path.last() {
            self.gs.path.pop();
        }
        self.gs.path.push(Seg::Move(p.0, p.1));
        self.gs.current = Some(p);
        self.gs.start = Some(p);
    }

    pub fn line_to(&mut self, p: (f32, f32)) {
        self.gs.path.push(Seg::Line(p.0, p.1));
        self.gs.current = Some(p);
    }

    pub fn curve_to(&mut self, a: (f32, f32), b: (f32, f32), c: (f32, f32)) {
        self.gs.path.push(Seg::Curve(a.0, a.1, b.0, b.1, c.0, c.1));
        self.gs.current = Some(c);
    }

    pub fn close(&mut self) {
        if self.gs.current.is_some() {
            self.gs.path.push(Seg::Close);
            self.gs.current = self.gs.start;
        }
    }

    pub fn new_path(&mut self) {
        self.gs.path.clear();
        self.gs.current = None;
        self.gs.start = None;
    }

    /// The current path as a `tiny-skia` path (device space).
    pub fn path(&self) -> Option<Path> {
        build(&self.gs.path)
    }

    fn paint(&self) -> Paint<'static> {
        let mut p = Paint::default();
        let c = self.gs.rgb.map(|v| (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8);
        p.set_color_rgba8(c[0], c[1], c[2], 255);
        p.anti_alias = true;
        p
    }

    pub fn fill(&mut self, rule: FillRule) {
        if let Some(path) = self.path() {
            let paint = self.paint();
            let clip = self.gs.clip.clone();
            self.pixmap
                .fill_path(&path, &paint, rule, Transform::identity(), clip.as_deref());
        }
    }

    fn stroke_style(&self) -> Stroke {
        let mut s = Stroke {
            width: self.gs.line_width,
            line_cap: self.gs.cap,
            line_join: self.gs.join,
            miter_limit: self.gs.miter,
            dash: None,
        };
        if !self.gs.dash.0.is_empty() {
            let mut arr = self.gs.dash.0.clone();
            if arr.len() % 2 == 1 {
                arr.extend_from_within(..);
            }
            s.dash = StrokeDash::new(arr, self.gs.dash.1);
        }
        if s.width == 0.0 {
            // The thinnest line the device shows.
            let (sx, sy) = self.gs.ctm.get_scale();
            s.width = 1.0 / sx.max(sy).max(1e-6);
        }
        s
    }

    pub fn stroke(&mut self) {
        let Some(path) = self.path() else { return };
        let Some(inv) = self.gs.ctm.invert() else {
            return;
        };
        let Some(user) = path.transform(inv) else {
            return;
        };
        let paint = self.paint();
        let stroke = self.stroke_style();
        let clip = self.gs.clip.clone();
        self.pixmap
            .stroke_path(&user, &paint, &stroke, self.gs.ctm, clip.as_deref());
    }

    /// The stroke's outline as the current path (`strokepath`).
    pub fn stroke_path(&mut self) {
        let Some(path) = self.path() else { return };
        let Some(inv) = self.gs.ctm.invert() else {
            return;
        };
        let Some(user) = path.transform(inv) else {
            return;
        };
        let res = resvg::tiny_skia::PathStroker::compute_resolution_scale(&self.gs.ctm);
        let Some(outline) = user
            .stroke(&self.stroke_style(), res)
            .and_then(|p| p.transform(self.gs.ctm))
        else {
            return;
        };
        self.new_path();
        append(self, &outline);
    }

    pub fn clip(&mut self, rule: FillRule) {
        let (w, h) = (self.pixmap.width(), self.pixmap.height());
        let path = self.path();
        let mask = match &self.gs.clip {
            Some(m) => {
                let mut m = (**m).clone();
                match &path {
                    Some(p) if !super::super::covers_nothing(p) => {
                        m.intersect_path(p, rule, true, Transform::identity());
                    }
                    _ => m.clear(),
                }
                m
            }
            None => {
                let Some(mut m) = Mask::new(w, h) else { return };
                if let Some(p) = path.as_ref().filter(|p| !super::super::covers_nothing(p)) {
                    m.fill_path(p, rule, true, Transform::identity());
                }
                m
            }
        };
        self.gs.clip = Some(Rc::new(mask));
    }

    /// Draws `pixmap` (an image's samples, first row first) with the
    /// image matrix `m` (user space to image space).
    pub fn draw_image(&mut self, pixmap: &Pixmap, m: Transform) {
        let Some(inv) = m.invert() else { return };
        let ts = self.gs.ctm.pre_concat(inv);
        let paint = PixmapPaint {
            opacity: 1.0,
            blend_mode: resvg::tiny_skia::BlendMode::SourceOver,
            quality: FilterQuality::Bilinear,
        };
        let clip = self.gs.clip.clone();
        self.pixmap
            .draw_pixmap(0, 0, pixmap.as_ref(), &paint, ts, clip.as_deref());
    }
}

pub(super) fn build(segs: &[Seg]) -> Option<Path> {
    let mut pb = PathBuilder::new();
    for s in segs {
        match *s {
            Seg::Move(x, y) => pb.move_to(x, y),
            Seg::Line(x, y) => pb.line_to(x, y),
            Seg::Curve(a, b, c, d, e, f) => pb.cubic_to(a, b, c, d, e, f),
            Seg::Close => pb.close(),
        }
    }
    pb.finish()
}

/// Appends a device-space path's segments to the current path.
pub(super) fn append(g: &mut Graphics, p: &Path) {
    use resvg::tiny_skia::PathSegment;
    for seg in p.segments() {
        match seg {
            PathSegment::MoveTo(a) => g.move_to((a.x, a.y)),
            PathSegment::LineTo(a) => g.line_to((a.x, a.y)),
            PathSegment::QuadTo(a, b) => {
                let c = g.gs.current.unwrap_or((a.x, a.y));
                let c1 = (c.0 + 2.0 / 3.0 * (a.x - c.0), c.1 + 2.0 / 3.0 * (a.y - c.1));
                let c2 = (b.x + 2.0 / 3.0 * (a.x - b.x), b.y + 2.0 / 3.0 * (a.y - b.y));
                g.curve_to(c1, c2, (b.x, b.y));
            }
            PathSegment::CubicTo(a, b, c) => g.curve_to((a.x, a.y), (b.x, b.y), (c.x, c.y)),
            PathSegment::Close => g.close(),
        }
    }
}

fn pop_xy(it: &mut Interp) -> Result<(f64, f64), Ctl> {
    let y = it.pop_num()?;
    let x = it.pop_num()?;
    Ok((x, y))
}

fn current(it: &Interp) -> Result<(f32, f32), Ctl> {
    it.g.gs.current.ok_or(Ctl::Error("nocurrentpoint"))
}

fn matrix_of(a: &PsArray) -> Result<Transform, Ctl> {
    let v = Interp::numbers(a);
    if v.len() != 6 {
        return err("rangecheck");
    }
    Ok(Transform::from_row(
        v[0] as f32,
        v[1] as f32,
        v[2] as f32,
        v[3] as f32,
        v[4] as f32,
        v[5] as f32,
    ))
}

fn store_matrix(a: &PsArray, m: Transform) {
    let vals = [m.sx, m.ky, m.kx, m.sy, m.tx, m.ty];
    let mut b = a.buf.borrow_mut();
    for (i, v) in vals.iter().enumerate() {
        if let Some(slot) = b.get_mut(a.start + i) {
            *slot = Obj::Real(f64::from(*v));
        }
    }
}

fn new_matrix(m: Transform) -> Obj {
    let a = PsArray::new(vec![Obj::Null; 6]);
    store_matrix(&a, m);
    Obj::Array(a, false)
}

/// `translate`/`scale`/`rotate`/`concat`: on the CTM, or on a matrix
/// operand returned modified.
fn transform_op(it: &mut Interp, make: fn(&mut Interp) -> Result<Transform, Ctl>) -> R {
    if let Some(Obj::Array(a, _)) = it.ostack.last().cloned() {
        if a.len == 6 {
            it.pop()?;
            let m = make(it)?;
            store_matrix(&a, m);
            return it.push(Obj::Array(a, false));
        }
    }
    let m = make(it)?;
    it.g.gs.ctm = it.g.gs.ctm.pre_concat(m);
    Ok(())
}

/// A point mapped by the CTM or a matrix operand (`transform` family).
fn map_op(it: &mut Interp, inverse: bool, delta: bool) -> R {
    let m = match it.ostack.last().cloned() {
        Some(Obj::Array(a, _)) => {
            it.pop()?;
            matrix_of(&a)?
        }
        _ => it.g.gs.ctm,
    };
    let (x, y) = pop_xy(it)?;
    let m = if inverse {
        m.invert().ok_or(Ctl::Error("undefinedresult"))?
    } else {
        m
    };
    let m = if delta {
        Transform::from_row(m.sx, m.ky, m.kx, m.sy, 0.0, 0.0)
    } else {
        m
    };
    let mut p = resvg::tiny_skia::Point::from_xy(x as f32, y as f32);
    m.map_points(std::slice::from_mut(&mut p));
    it.push(Obj::Real(f64::from(p.x)))?;
    it.push(Obj::Real(f64::from(p.y)))
}

/// Arc from angle `a1` to `a2` (degrees) as Bézier curves, in user space.
fn arc(it: &mut Interp, x: f64, y: f64, r: f64, a1: f64, mut a2: f64, ccw: bool) {
    if ccw {
        while a2 < a1 {
            a2 += 360.0;
        }
    } else {
        while a2 > a1 {
            a2 -= 360.0;
        }
    }
    let total = a2 - a1;
    let n = ((total.abs() / 90.0).ceil() as usize).clamp(1, 64);
    let step = total / n as f64;
    let pt = |a: f64| (x + r * a.to_radians().cos(), y + r * a.to_radians().sin());
    let start = pt(a1);
    let d = it.g.to_device(start.0, start.1);
    if it.g.gs.current.is_some() {
        it.g.line_to(d);
    } else {
        it.g.move_to(d);
    }
    for i in 0..n {
        let (s, e) = (a1 + step * i as f64, a1 + step * (i + 1) as f64);
        let k = 4.0 / 3.0 * ((e - s).to_radians() / 4.0).tan();
        let (p0, p3) = (pt(s), pt(e));
        let (sr, er) = (s.to_radians(), e.to_radians());
        let c1 = (p0.0 - k * r * sr.sin(), p0.1 + k * r * sr.cos());
        let c2 = (p3.0 + k * r * er.sin(), p3.1 - k * r * er.cos());
        let (a, b, c) = (
            it.g.to_device(c1.0, c1.1),
            it.g.to_device(c2.0, c2.1),
            it.g.to_device(p3.0, p3.1),
        );
        it.g.curve_to(a, b, c);
    }
}

/// `arct`/`arcto`: a line toward (x1, y1) then an arc tangent to both
/// lines; the tangent points.
fn arct(it: &mut Interp) -> Result<[f64; 4], Ctl> {
    let r = it.pop_num()?;
    let (x2, y2) = pop_xy(it)?;
    let (x1, y1) = pop_xy(it)?;
    let cur = current(it)?;
    let (x0, y0) =
        it.g.to_user(cur.0, cur.1)
            .ok_or(Ctl::Error("undefinedresult"))?;
    let (ax, ay, bx, by) = (x0 - x1, y0 - y1, x2 - x1, y2 - y1);
    let (la, lb) = (ax.hypot(ay), bx.hypot(by));
    if la == 0.0 || lb == 0.0 {
        let d = it.g.to_device(x1, y1);
        it.g.line_to(d);
        return Ok([x1, y1, x1, y1]);
    }
    let cos = ((ax * bx + ay * by) / (la * lb)).clamp(-1.0, 1.0);
    let half = cos.acos() / 2.0;
    if half.sin().abs() < 1e-9 {
        let d = it.g.to_device(x1, y1);
        it.g.line_to(d);
        return Ok([x1, y1, x1, y1]);
    }
    let dist = r / half.tan();
    let t1 = (x1 + ax / la * dist, y1 + ay / la * dist);
    let t2 = (x1 + bx / lb * dist, y1 + by / lb * dist);
    let d = it.g.to_device(t1.0, t1.1);
    it.g.line_to(d);
    // The center, then the arc between the tangent points.
    let bis = (ax / la + bx / lb, ay / la + by / lb);
    let bl = bis.0.hypot(bis.1);
    let cd = r / half.sin();
    let c = (x1 + bis.0 / bl * cd, y1 + bis.1 / bl * cd);
    let a1 = (t1.1 - c.1).atan2(t1.0 - c.0).to_degrees();
    let a2 = (t2.1 - c.1).atan2(t2.0 - c.0).to_degrees();
    let cross = ax * by - ay * bx;
    arc(it, c.0, c.1, r, a1, a2, cross < 0.0);
    Ok([t1.0, t1.1, t2.0, t2.1])
}

/// The RGB of color `comps` in color space `space`.
pub(super) fn to_rgb(it: &mut Interp, space: &Obj, comps: &[f64]) -> [f32; 3] {
    let c = |i: usize| comps.get(i).copied().unwrap_or(0.0).clamp(0.0, 1.0) as f32;
    let (name, arr) = match space {
        Obj::Name(n, _) => (n.to_string(), None),
        Obj::Array(a, _) => (
            a.get(0)
                .map(|o| match o {
                    Obj::Name(n, _) => n.to_string(),
                    _ => String::new(),
                })
                .unwrap_or_default(),
            Some(a.clone()),
        ),
        _ => (String::new(), None),
    };
    match name.as_str() {
        "DeviceRGB" | "CIEBasedABC" | "CalRGB" => [c(0), c(1), c(2)],
        "DeviceCMYK" => super::super::pdf::cmyk(c(0), c(1), c(2), c(3)),
        "Indexed" => {
            let Some(a) = arr else { return [0.0; 3] };
            let base = a.get(1).unwrap_or(Obj::Null);
            let n = components(&base);
            let i = comps.first().copied().unwrap_or(0.0).round().max(0.0) as usize;
            let vals: Vec<f64> = match a.get(3) {
                Some(Obj::Str(s, _)) => {
                    let b = s.bytes();
                    (0..n)
                        .map(|k| f64::from(b.get(i * n + k).copied().unwrap_or(0)) / 255.0)
                        .collect()
                }
                Some(p @ Obj::Array(_, true)) => {
                    let before = it.ostack.len();
                    let _ = it.push(Obj::Int(i as i64)).and_then(|_| it.call(p));
                    let got: Vec<f64> = it
                        .ostack
                        .drain(before.min(it.ostack.len())..)
                        .map(|o| o.num().unwrap_or(0.0))
                        .collect();
                    got
                }
                _ => vec![0.0; n],
            };
            to_rgb(it, &base, &vals)
        }
        "Separation" | "DeviceN" => {
            let Some(a) = arr else { return [0.0; 3] };
            let alt = a.get(2).unwrap_or(Obj::Null);
            let tint = a.get(3).unwrap_or(Obj::Null);
            let before = it.ostack.len();
            for v in comps {
                let _ = it.push(Obj::Real(*v));
            }
            if it.call(tint).is_err() {
                it.ostack.truncate(before);
                return [0.0; 3];
            }
            let got: Vec<f64> = it
                .ostack
                .drain(before.min(it.ostack.len())..)
                .map(|o| o.num().unwrap_or(0.0))
                .collect();
            to_rgb(it, &alt, &got)
        }
        "Pattern" => [0.5; 3],
        _ => [c(0); 3],
    }
}

pub(super) fn components(space: &Obj) -> usize {
    let name = match space {
        Obj::Name(n, _) => n.to_string(),
        Obj::Array(a, _) => match a.get(0) {
            Some(Obj::Name(n, _)) => {
                if &*n == "DeviceN" {
                    return match a.get(1) {
                        Some(Obj::Array(names, _)) => names.len,
                        _ => 1,
                    };
                }
                n.to_string()
            }
            _ => String::new(),
        },
        _ => String::new(),
    };
    match name.as_str() {
        "DeviceRGB" | "CIEBasedABC" | "CalRGB" | "Lab" => 3,
        "DeviceCMYK" => 4,
        _ => 1,
    }
}

fn set_color(it: &mut Interp, space: Obj, comps: Vec<f64>) {
    let rgb = to_rgb(it, &space, &comps);
    it.g.gs.space = space;
    it.g.gs.comps = comps;
    it.g.gs.rgb = rgb;
}

fn named(n: &str) -> Obj {
    Obj::Name(Rc::from(n), false)
}

/// Reads an image's samples from its data sources: procedures called
/// until enough data, strings, files.
fn read_samples(it: &mut Interp, src: &Obj, needed: usize) -> Result<(Vec<u8>, bool), Ctl> {
    let mut data = Vec::with_capacity(needed.min(MAX_PIXELS * 4));
    match src {
        Obj::Str(s, _) => {
            let b = s.bytes();
            if b.is_empty() {
                return Ok((data, true));
            }
            // A string source is reused as often as needed.
            while data.len() < needed {
                data.extend_from_slice(&b);
            }
        }
        Obj::File(f) => {
            let mut st = f.0.borrow_mut();
            let end = (st.pos + needed).min(st.data.len());
            data.extend_from_slice(&st.data[st.pos.min(end)..end]);
            st.pos = end;
        }
        p => {
            let mut calls = 0;
            while data.len() < needed && calls < 1_000_000 {
                calls += 1;
                it.call(p.clone())?;
                let s = it.pop_string()?.bytes();
                if s.is_empty() {
                    break;
                }
                data.extend_from_slice(&s);
            }
        }
    }
    let short = data.len() < needed;
    data.truncate(needed);
    Ok((data, short))
}

/// The common part of `image`, `colorimage` and `imagemask`.
#[allow(clippy::too_many_arguments)]
fn image(
    it: &mut Interp,
    w: usize,
    h: usize,
    bps: usize,
    matrix: Transform,
    sources: Vec<Obj>,
    space: Obj,
    mask: Option<bool>,
    decode: Option<Vec<f64>>,
) -> R {
    if w == 0
        || h == 0
        || w > MAX_SIDE
        || h > MAX_SIDE
        || w * h > MAX_PIXELS
        || !matches!(bps, 1 | 2 | 4 | 8 | 12 | 16)
    {
        return err("rangecheck");
    }
    let n = if mask.is_some() {
        1
    } else {
        components(&space)
    };
    // A DCT-encoded source: the JPEG itself.
    let jpeg = matches!(sources.first(), Some(Obj::File(f)) if f.0.borrow().data.starts_with(&[0xFF, 0xD8]));
    let mut pixmap = Pixmap::new(w as u32, h as u32).ok_or(Ctl::Error("limitcheck"))?;
    if jpeg {
        let Some(Obj::File(f)) = sources.first() else {
            return Ok(());
        };
        let data = f.0.borrow().data.clone();
        if let Ok((img, cut)) = crate::viewer::images::recover::jpeg(&data) {
            it.partial |= cut;
            let img = img.to_rgba8().into_raw();
            for (px, c) in pixmap.pixels_mut().iter_mut().zip(img.chunks(4)) {
                *px = PremultipliedColorU8::from_rgba(c[0], c[1], c[2], 255)
                    .unwrap_or(PremultipliedColorU8::TRANSPARENT);
            }
            it.g.draw_image(&pixmap, matrix);
        }
        return Ok(());
    }
    let row = (w * n * bps).div_ceil(8);
    let (data, short) = if sources.len() > 1 {
        // One source per component, interleaved here.
        let per = (w * bps).div_ceil(8) * h;
        let mut planes = Vec::new();
        for s in &sources {
            planes.push(read_samples(it, s, per)?.0);
        }
        if bps != 8 {
            return err("rangecheck");
        }
        let mut d = Vec::with_capacity(w * h * n);
        for i in 0..w * h {
            for p in &planes {
                d.push(p.get(i).copied().unwrap_or(0));
            }
        }
        (d, false)
    } else {
        read_samples(
            it,
            sources.first().ok_or(Ctl::Error("stackunderflow"))?,
            row * h,
        )?
    };
    it.partial |= short;
    let max = ((1u32 << bps) - 1) as f64;
    let sample = |bit: usize| -> u32 {
        match bps {
            8 => u32::from(data.get(bit / 8).copied().unwrap_or(0)),
            16 => {
                u32::from(data.get(bit / 8).copied().unwrap_or(0)) << 8
                    | u32::from(data.get(bit / 8 + 1).copied().unwrap_or(0))
            }
            12 => {
                let b0 = u32::from(data.get(bit / 8).copied().unwrap_or(0));
                let b1 = u32::from(data.get(bit / 8 + 1).copied().unwrap_or(0));
                if bit.is_multiple_of(8) {
                    (b0 << 4) | (b1 >> 4)
                } else {
                    ((b0 & 15) << 8) | b1
                }
            }
            _ => {
                let byte = data.get(bit / 8).copied().unwrap_or(0);
                u32::from(byte >> (8 - bps - bit % 8)) & ((1 << bps) - 1)
            }
        }
    };
    let ranges: Vec<(f64, f64)> = match &decode {
        Some(d) if d.len() >= 2 * n => d.chunks(2).map(|p| (p[0], p[1])).collect(),
        _ => {
            let indexed = matches!(&space, Obj::Array(a, _) if matches!(a.get(0), Some(Obj::Name(ref k, _)) if &**k == "Indexed"));
            vec![(0.0, if indexed { max } else { 1.0 }); n]
        }
    };
    let rgb = it.g.gs.rgb;
    let mut lut: Vec<Option<[f32; 3]>> = if n == 1 && bps <= 8 && mask.is_none() {
        vec![None; 256]
    } else {
        Vec::new()
    };
    let mut comps = vec![0f64; n];
    for y in 0..h {
        for x in 0..w {
            let base = y * row * 8 + x * n * bps;
            let px = if let Some(paint_ones) = mask {
                if (sample(base) == 1) == paint_ones {
                    let c = rgb.map(|v| (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8);
                    PremultipliedColorU8::from_rgba(c[0], c[1], c[2], 255)
                } else {
                    Some(PremultipliedColorU8::TRANSPARENT)
                }
            } else {
                let c = if !lut.is_empty() {
                    let s = sample(base) as usize;
                    match lut[s] {
                        Some(c) => c,
                        None => {
                            let (d0, d1) = ranges[0];
                            let c = to_rgb(it, &space, &[d0 + s as f64 * (d1 - d0) / max]);
                            lut[s] = Some(c);
                            c
                        }
                    }
                } else {
                    for (k, c) in comps.iter_mut().enumerate() {
                        let (d0, d1) = ranges.get(k).copied().unwrap_or((0.0, 1.0));
                        *c = d0 + f64::from(sample(base + k * bps)) * (d1 - d0) / max;
                    }
                    to_rgb(it, &space, &comps)
                };
                let c = c.map(|v| (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8);
                PremultipliedColorU8::from_rgba(c[0], c[1], c[2], 255)
            };
            pixmap.pixels_mut()[y * w + x] = px.unwrap_or(PremultipliedColorU8::TRANSPARENT);
        }
    }
    it.g.draw_image(&pixmap, matrix);
    Ok(())
}

/// The dictionary form of `image`/`imagemask` (Level 2).
fn image_dict(it: &mut Interp, d: &super::object::PsDict, mask: Option<bool>) -> R {
    let int = |k: &str| d.get_name(k).and_then(|o| o.num()).unwrap_or(0.0) as usize;
    let (w, h, bps) = (int("Width"), int("Height"), int("BitsPerComponent").max(1));
    let m = match d.get_name("ImageMatrix") {
        Some(Obj::Array(a, _)) => matrix_of(&a)?,
        _ => return err("typecheck"),
    };
    let decode = match d.get_name("Decode") {
        Some(Obj::Array(a, _)) => Some(Interp::numbers(&a)),
        _ => None,
    };
    let src = d.get_name("DataSource").ok_or(Ctl::Error("undefined"))?;
    let sources = match &src {
        Obj::Array(a, false)
            if d.get_name("MultipleDataSources")
                .is_some_and(|o| matches!(o, Obj::Bool(true))) =>
        {
            a.items()
        }
        _ => vec![src],
    };
    let space = it.g.gs.space.clone();
    // A mask paints its 0 samples by default (Decode [0 1]), its 1s with
    // Decode [1 0] -- the operand form's polarity.
    let mask = mask.map(|_| {
        decode
            .as_ref()
            .is_some_and(|d| d.first().copied().unwrap_or(0.0) > 0.5)
    });
    image(
        it,
        w,
        h,
        bps,
        m,
        sources,
        space,
        mask,
        if mask.is_some() { None } else { decode },
    )
}

fn rect_args(it: &mut Interp) -> Result<Vec<[f64; 4]>, Ctl> {
    match it.ostack.last() {
        Some(Obj::Array(..)) => {
            let a = it.pop_array()?;
            Ok(Interp::numbers(&a)
                .chunks_exact(4)
                .map(|c| [c[0], c[1], c[2], c[3]])
                .collect())
        }
        _ => {
            let hh = it.pop_num()?;
            let ww = it.pop_num()?;
            let (x, y) = pop_xy(it)?;
            Ok(vec![[x, y, ww, hh]])
        }
    }
}

fn rect_path(it: &mut Interp, rects: &[[f64; 4]]) {
    it.g.new_path();
    for r in rects {
        let p = [
            (r[0], r[1]),
            (r[0] + r[2], r[1]),
            (r[0] + r[2], r[1] + r[3]),
            (r[0], r[1] + r[3]),
        ];
        let d: Vec<(f32, f32)> = p.iter().map(|&(x, y)| it.g.to_device(x, y)).collect();
        it.g.move_to(d[0]);
        it.g.line_to(d[1]);
        it.g.line_to(d[2]);
        it.g.line_to(d[3]);
        it.g.close();
    }
}

pub(super) fn ops() -> Vec<(&'static str, Handler)> {
    vec![
        ("gsave", |it| {
            it.g.gsave();
            Ok(())
        }),
        ("grestore", |it| {
            // Not below the innermost `save`.
            let floor = it.saves.last().copied().map_or(0, |d| d + 1);
            if it.g.stack_depth() > floor {
                it.g.grestore();
            }
            Ok(())
        }),
        ("grestoreall", |it| {
            let floor = it.saves.last().copied().map_or(0, |d| d + 1);
            it.g.restore_to(floor);
            Ok(())
        }),
        ("initgraphics", |it| {
            it.g.gs.ctm = it.g.base;
            it.g.new_path();
            it.g.gs.clip = None;
            set_color(it, named("DeviceGray"), vec![0.0]);
            it.g.gs.line_width = 1.0;
            it.g.gs.dash = (Vec::new(), 0.0);
            Ok(())
        }),
        ("setlinewidth", |it| {
            it.g.gs.line_width = it.pop_f32()?.abs();
            Ok(())
        }),
        ("currentlinewidth", |it| {
            it.push(Obj::Real(f64::from(it.g.gs.line_width)))
        }),
        ("setlinecap", |it| {
            it.g.gs.cap = match it.pop_int()? {
                1 => LineCap::Round,
                2 => LineCap::Square,
                _ => LineCap::Butt,
            };
            Ok(())
        }),
        ("currentlinecap", |it| {
            it.push(Obj::Int(match it.g.gs.cap {
                LineCap::Butt => 0,
                LineCap::Round => 1,
                LineCap::Square => 2,
            }))
        }),
        ("setlinejoin", |it| {
            it.g.gs.join = match it.pop_int()? {
                1 => LineJoin::Round,
                2 => LineJoin::Bevel,
                _ => LineJoin::Miter,
            };
            Ok(())
        }),
        ("currentlinejoin", |it| {
            it.push(Obj::Int(match it.g.gs.join {
                LineJoin::Round => 1,
                LineJoin::Bevel => 2,
                _ => 0,
            }))
        }),
        ("setmiterlimit", |it| {
            it.g.gs.miter = it.pop_f32()?.max(1.0);
            Ok(())
        }),
        ("currentmiterlimit", |it| {
            it.push(Obj::Real(f64::from(it.g.gs.miter)))
        }),
        ("setdash", |it| {
            let phase = it.pop_f32()?;
            let a = it.pop_array()?;
            let v: Vec<f32> = Interp::numbers(&a)
                .iter()
                .map(|&x| x.max(0.0) as f32)
                .collect();
            it.g.gs.dash = (
                if v.iter().any(|&x| x > 0.0) {
                    v
                } else {
                    Vec::new()
                },
                phase,
            );
            Ok(())
        }),
        ("currentdash", |it| {
            let a =
                it.g.gs
                    .dash
                    .0
                    .iter()
                    .map(|&v| Obj::Real(f64::from(v)))
                    .collect();
            it.push(Obj::Array(PsArray::new(a), false))?;
            it.push(Obj::Real(f64::from(it.g.gs.dash.1)))
        }),
        ("setflat", |it| {
            it.g.gs.flat = it.pop_num()?;
            Ok(())
        }),
        ("currentflat", |it| it.push(Obj::Real(it.g.gs.flat))),
        // Colors.
        ("setgray", |it| {
            let v = it.pop_num()?;
            set_color(it, named("DeviceGray"), vec![v]);
            Ok(())
        }),
        ("currentgray", |it| {
            let [r, g, b] = it.g.gs.rgb;
            it.push(Obj::Real(f64::from(0.3 * r + 0.59 * g + 0.11 * b)))
        }),
        ("setrgbcolor", |it| {
            let b = it.pop_num()?;
            let (r, g) = pop_xy(it)?;
            set_color(it, named("DeviceRGB"), vec![r, g, b]);
            Ok(())
        }),
        ("currentrgbcolor", |it| {
            for v in it.g.gs.rgb {
                it.push(Obj::Real(f64::from(v)))?;
            }
            Ok(())
        }),
        ("setcmykcolor", |it| {
            let k = it.pop_num()?;
            let y = it.pop_num()?;
            let (c, m) = pop_xy(it)?;
            set_color(it, named("DeviceCMYK"), vec![c, m, y, k]);
            Ok(())
        }),
        ("currentcmykcolor", |it| {
            let comps = it.g.gs.comps.clone();
            if components(&it.g.gs.space) == 4 {
                for v in comps {
                    it.push(Obj::Real(v))?;
                }
                return Ok(());
            }
            let [r, g, b] = it.g.gs.rgb.map(f64::from);
            let k = 1.0 - r.max(g).max(b);
            for v in [1.0 - r - k, 1.0 - g - k, 1.0 - b - k, k] {
                it.push(Obj::Real(v.max(0.0)))?;
            }
            Ok(())
        }),
        ("sethsbcolor", |it| {
            let v = it.pop_num()?;
            let (h, s) = pop_xy(it)?;
            let h6 = (h.fract() * 6.0).max(0.0);
            let (i, f) = (h6.floor() as i32, h6.fract());
            let (p, q, t) = (v * (1.0 - s), v * (1.0 - s * f), v * (1.0 - s * (1.0 - f)));
            let (r, g, b) = match i {
                0 => (v, t, p),
                1 => (q, v, p),
                2 => (p, v, t),
                3 => (p, q, v),
                4 => (t, p, v),
                _ => (v, p, q),
            };
            set_color(it, named("DeviceRGB"), vec![r, g, b]);
            Ok(())
        }),
        ("currenthsbcolor", |it| {
            let [r, g, b] = it.g.gs.rgb.map(f64::from);
            let (max, min) = (r.max(g).max(b), r.min(g).min(b));
            let d = max - min;
            let h = if d == 0.0 {
                0.0
            } else if max == r {
                ((g - b) / d).rem_euclid(6.0) / 6.0
            } else if max == g {
                ((b - r) / d + 2.0) / 6.0
            } else {
                ((r - g) / d + 4.0) / 6.0
            };
            it.push(Obj::Real(h))?;
            it.push(Obj::Real(if max == 0.0 { 0.0 } else { d / max }))?;
            it.push(Obj::Real(max))
        }),
        ("setcolorspace", |it| {
            let space = it.pop()?;
            // The initial color: 0s, a tint's maximum, an index of 0.
            let n = components(&space);
            let init = match &space {
                Obj::Array(a, _) if matches!(a.get(0), Some(Obj::Name(ref k, _)) if &**k == "Separation" || &**k == "DeviceN") =>
                {
                    vec![1.0; n]
                }
                Obj::Name(k, _) if &**k == "DeviceCMYK" => vec![0.0, 0.0, 0.0, 1.0],
                _ => vec![0.0; n],
            };
            set_color(it, space, init);
            Ok(())
        }),
        ("currentcolorspace", |it| {
            let s = match &it.g.gs.space {
                o @ Obj::Array(..) => o.clone(),
                o => Obj::Array(PsArray::new(vec![o.clone()]), false),
            };
            it.push(s)
        }),
        ("setcolor", |it| {
            let n = components(&it.g.gs.space);
            // A pattern operand (dictionary) is accepted and drawn gray.
            if let Some(Obj::Dict(_)) = it.ostack.last() {
                it.pop()?;
                it.g.gs.rgb = [0.5; 3];
                return Ok(());
            }
            let mut comps = Vec::with_capacity(n);
            for _ in 0..n {
                comps.push(it.pop_num()?);
            }
            comps.reverse();
            let space = it.g.gs.space.clone();
            set_color(it, space, comps);
            Ok(())
        }),
        ("currentcolor", |it| {
            for v in it.g.gs.comps.clone() {
                it.push(Obj::Real(v))?;
            }
            Ok(())
        }),
        ("setpattern", |it| {
            it.pop()?;
            it.g.gs.rgb = [0.5; 3];
            Ok(())
        }),
        // Device and rendering settings: accepted, no effect.
        ("setscreen", |it| {
            (0..3).try_for_each(|_| it.pop().map(|_| ()))
        }),
        ("setcolorscreen", |it| {
            (0..12).try_for_each(|_| it.pop().map(|_| ()))
        }),
        ("currentscreen", |it| {
            it.push(Obj::Int(60))?;
            it.push(Obj::Int(0))?;
            it.push(Obj::Array(
                PsArray::new(vec![Obj::Name(Rc::from("pop"), true)]),
                true,
            ))
        }),
        ("settransfer", |it| it.pop().map(|_| ())),
        ("currenttransfer", |it| {
            it.push(Obj::Array(PsArray::new(Vec::new()), true))
        }),
        ("setcolortransfer", |it| {
            (0..4).try_for_each(|_| it.pop().map(|_| ()))
        }),
        ("setblackgeneration", |it| it.pop().map(|_| ())),
        ("currentblackgeneration", |it| {
            it.push(Obj::Array(PsArray::new(Vec::new()), true))
        }),
        ("setundercolorremoval", |it| it.pop().map(|_| ())),
        ("currentundercolorremoval", |it| {
            it.push(Obj::Array(PsArray::new(Vec::new()), true))
        }),
        ("sethalftone", |it| it.pop().map(|_| ())),
        ("setcolorrendering", |it| it.pop().map(|_| ())),
        ("setoverprint", |it| it.pop().map(|_| ())),
        ("currentoverprint", |it| it.push(Obj::Bool(false))),
        ("setstrokeadjust", |it| it.pop().map(|_| ())),
        ("currentstrokeadjust", |it| it.push(Obj::Bool(false))),
        ("setsmoothness", |it| it.pop().map(|_| ())),
        ("setpagedevice", |it| it.pop().map(|_| ())),
        ("currentpagedevice", |it| {
            let d = super::object::PsDict::new();
            let (w, h) = (it.g.pixmap.width(), it.g.pixmap.height());
            d.put_name(
                "PageSize",
                Obj::Array(
                    PsArray::new(vec![Obj::Int(i64::from(w)), Obj::Int(i64::from(h))]),
                    false,
                ),
            );
            it.push(Obj::Dict(d))
        }),
        // Coordinate systems.
        ("matrix", |it| it.push(new_matrix(Transform::identity()))),
        ("identmatrix", |it| {
            let a = it.pop_array()?;
            store_matrix(&a, Transform::identity());
            it.push(Obj::Array(a, false))
        }),
        ("currentmatrix", |it| {
            let a = it.pop_array()?;
            store_matrix(&a, it.g.gs.ctm);
            it.push(Obj::Array(a, false))
        }),
        ("defaultmatrix", |it| {
            let a = it.pop_array()?;
            store_matrix(&a, it.g.base);
            it.push(Obj::Array(a, false))
        }),
        ("setmatrix", |it| {
            let a = it.pop_array()?;
            it.g.gs.ctm = matrix_of(&a)?;
            Ok(())
        }),
        ("initmatrix", |it| {
            it.g.gs.ctm = it.g.base;
            Ok(())
        }),
        ("translate", |it| {
            transform_op(it, |it| {
                let (x, y) = pop_xy(it)?;
                Ok(Transform::from_translate(x as f32, y as f32))
            })
        }),
        ("scale", |it| {
            transform_op(it, |it| {
                let (x, y) = pop_xy(it)?;
                Ok(Transform::from_scale(x as f32, y as f32))
            })
        }),
        ("rotate", |it| {
            transform_op(it, |it| {
                let a = it.pop_num()?.to_radians();
                Ok(Transform::from_row(
                    a.cos() as f32,
                    a.sin() as f32,
                    -a.sin() as f32,
                    a.cos() as f32,
                    0.0,
                    0.0,
                ))
            })
        }),
        ("concat", |it| {
            let a = it.pop_array()?;
            let m = matrix_of(&a)?;
            it.g.gs.ctm = it.g.gs.ctm.pre_concat(m);
            Ok(())
        }),
        ("concatmatrix", |it| {
            let dst = it.pop_array()?;
            let b = matrix_of(&it.pop_array()?)?;
            let a = matrix_of(&it.pop_array()?)?;
            store_matrix(&dst, b.pre_concat(a));
            it.push(Obj::Array(dst, false))
        }),
        ("invertmatrix", |it| {
            let dst = it.pop_array()?;
            let m = matrix_of(&it.pop_array()?)?;
            store_matrix(&dst, m.invert().ok_or(Ctl::Error("undefinedresult"))?);
            it.push(Obj::Array(dst, false))
        }),
        ("transform", |it| map_op(it, false, false)),
        ("itransform", |it| map_op(it, true, false)),
        ("dtransform", |it| map_op(it, false, true)),
        ("idtransform", |it| map_op(it, true, true)),
        // Paths.
        ("newpath", |it| {
            it.g.new_path();
            Ok(())
        }),
        ("currentpoint", |it| {
            let c = current(it)?;
            let (x, y) =
                it.g.to_user(c.0, c.1)
                    .ok_or(Ctl::Error("undefinedresult"))?;
            it.push(Obj::Real(x))?;
            it.push(Obj::Real(y))
        }),
        ("moveto", |it| {
            let (x, y) = pop_xy(it)?;
            let d = it.g.to_device(x, y);
            it.g.move_to(d);
            Ok(())
        }),
        ("rmoveto", |it| {
            let (dx, dy) = pop_xy(it)?;
            let c = current(it)?;
            let (x, y) =
                it.g.to_user(c.0, c.1)
                    .ok_or(Ctl::Error("undefinedresult"))?;
            let d = it.g.to_device(x + dx, y + dy);
            it.g.move_to(d);
            Ok(())
        }),
        ("lineto", |it| {
            let (x, y) = pop_xy(it)?;
            current(it)?;
            let d = it.g.to_device(x, y);
            it.g.line_to(d);
            Ok(())
        }),
        ("rlineto", |it| {
            let (dx, dy) = pop_xy(it)?;
            let c = current(it)?;
            let (x, y) =
                it.g.to_user(c.0, c.1)
                    .ok_or(Ctl::Error("undefinedresult"))?;
            let d = it.g.to_device(x + dx, y + dy);
            it.g.line_to(d);
            Ok(())
        }),
        ("curveto", |it| {
            let (x3, y3) = pop_xy(it)?;
            let (x2, y2) = pop_xy(it)?;
            let (x1, y1) = pop_xy(it)?;
            current(it)?;
            let (a, b, c) = (
                it.g.to_device(x1, y1),
                it.g.to_device(x2, y2),
                it.g.to_device(x3, y3),
            );
            it.g.curve_to(a, b, c);
            Ok(())
        }),
        ("rcurveto", |it| {
            let (x3, y3) = pop_xy(it)?;
            let (x2, y2) = pop_xy(it)?;
            let (x1, y1) = pop_xy(it)?;
            let c = current(it)?;
            let (x, y) =
                it.g.to_user(c.0, c.1)
                    .ok_or(Ctl::Error("undefinedresult"))?;
            let (a, b, d) = (
                it.g.to_device(x + x1, y + y1),
                it.g.to_device(x + x2, y + y2),
                it.g.to_device(x + x3, y + y3),
            );
            it.g.curve_to(a, b, d);
            Ok(())
        }),
        ("closepath", |it| {
            it.g.close();
            Ok(())
        }),
        ("arc", |it| {
            let a2 = it.pop_num()?;
            let a1 = it.pop_num()?;
            let r = it.pop_num()?;
            let (x, y) = pop_xy(it)?;
            arc(it, x, y, r, a1, a2, true);
            Ok(())
        }),
        ("arcn", |it| {
            let a2 = it.pop_num()?;
            let a1 = it.pop_num()?;
            let r = it.pop_num()?;
            let (x, y) = pop_xy(it)?;
            arc(it, x, y, r, a1, a2, false);
            Ok(())
        }),
        ("arct", |it| arct(it).map(|_| ())),
        ("arcto", |it| {
            let t = arct(it)?;
            for v in t {
                it.push(Obj::Real(v))?;
            }
            Ok(())
        }),
        ("flattenpath", |_| Ok(())),
        ("reversepath", |_| Ok(())),
        ("strokepath", |it| {
            it.g.stroke_path();
            Ok(())
        }),
        ("setbbox", |it| {
            (0..4).try_for_each(|_| it.pop().map(|_| ()))
        }),
        ("pathbbox", |it| {
            let path = it.g.path().ok_or(Ctl::Error("nocurrentpoint"))?;
            let b = path.bounds();
            let inv = it.g.gs.ctm.invert().ok_or(Ctl::Error("undefinedresult"))?;
            let mut pts = [
                resvg::tiny_skia::Point::from_xy(b.left(), b.top()),
                resvg::tiny_skia::Point::from_xy(b.right(), b.top()),
                resvg::tiny_skia::Point::from_xy(b.right(), b.bottom()),
                resvg::tiny_skia::Point::from_xy(b.left(), b.bottom()),
            ];
            inv.map_points(&mut pts);
            let (x0, x1) = pts
                .iter()
                .fold((f32::MAX, f32::MIN), |(a, c), p| (a.min(p.x), c.max(p.x)));
            let (y0, y1) = pts
                .iter()
                .fold((f32::MAX, f32::MIN), |(a, c), p| (a.min(p.y), c.max(p.y)));
            for v in [x0, y0, x1, y1] {
                it.push(Obj::Real(f64::from(v)))?;
            }
            Ok(())
        }),
        ("pathforall", |it| {
            let close = it.pop_proc()?;
            let curve = it.pop_proc()?;
            let line = it.pop_proc()?;
            let mv = it.pop_proc()?;
            for s in it.g.gs.path.clone() {
                let user = |it: &Interp, x: f32, y: f32| it.g.to_user(x, y).unwrap_or((0.0, 0.0));
                match s {
                    Seg::Move(x, y) | Seg::Line(x, y) => {
                        let (ux, uy) = user(it, x, y);
                        it.push(Obj::Real(ux))?;
                        it.push(Obj::Real(uy))?;
                        it.call(if matches!(s, Seg::Move(..)) {
                            mv.clone()
                        } else {
                            line.clone()
                        })?;
                    }
                    Seg::Curve(a, b, c, d, e, f) => {
                        for (x, y) in [(a, b), (c, d), (e, f)] {
                            let (ux, uy) = user(it, x, y);
                            it.push(Obj::Real(ux))?;
                            it.push(Obj::Real(uy))?;
                        }
                        it.call(curve.clone())?;
                    }
                    Seg::Close => it.call(close.clone())?,
                }
            }
            Ok(())
        }),
        ("clippath", |it| {
            let (w, h) = (it.g.pixmap.width() as f32, it.g.pixmap.height() as f32);
            it.g.new_path();
            it.g.move_to((0.0, 0.0));
            it.g.line_to((w, 0.0));
            it.g.line_to((w, h));
            it.g.line_to((0.0, h));
            it.g.close();
            Ok(())
        }),
        ("initclip", |it| {
            it.g.gs.clip = None;
            Ok(())
        }),
        ("clip", |it| {
            it.g.clip(FillRule::Winding);
            Ok(())
        }),
        ("eoclip", |it| {
            it.g.clip(FillRule::EvenOdd);
            Ok(())
        }),
        ("rectclip", |it| {
            let r = rect_args(it)?;
            rect_path(it, &r);
            it.g.clip(FillRule::Winding);
            it.g.new_path();
            Ok(())
        }),
        // Painting.
        ("fill", |it| {
            it.g.fill(FillRule::Winding);
            it.g.new_path();
            Ok(())
        }),
        ("eofill", |it| {
            it.g.fill(FillRule::EvenOdd);
            it.g.new_path();
            Ok(())
        }),
        ("stroke", |it| {
            it.g.stroke();
            it.g.new_path();
            Ok(())
        }),
        ("rectfill", |it| {
            let r = rect_args(it)?;
            let saved = it.g.gs.path.clone();
            let cur = (it.g.gs.current, it.g.gs.start);
            rect_path(it, &r);
            it.g.fill(FillRule::Winding);
            it.g.gs.path = saved;
            (it.g.gs.current, it.g.gs.start) = cur;
            Ok(())
        }),
        ("rectstroke", |it| {
            if let Some(Obj::Array(m, _)) = it.ostack.last().cloned() {
                if m.len == 6 && it.ostack.len() >= 2 {
                    it.pop()?;
                }
            }
            let r = rect_args(it)?;
            let saved = it.g.gs.path.clone();
            let cur = (it.g.gs.current, it.g.gs.start);
            rect_path(it, &r);
            it.g.stroke();
            it.g.gs.path = saved;
            (it.g.gs.current, it.g.gs.start) = cur;
            Ok(())
        }),
        ("erasepage", |it| {
            it.g.pixmap.fill(resvg::tiny_skia::Color::WHITE);
            Ok(())
        }),
        ("showpage", |it| {
            // The page asked for ends the program; an earlier one is
            // printed, so to speak: the page erased, the state reset.
            if it.pages_done >= it.target_page {
                return Err(Ctl::Page);
            }
            it.pages_done += 1;
            it.g.pixmap.fill(resvg::tiny_skia::Color::WHITE);
            it.g.gs.ctm = it.g.base;
            it.g.gs.clip = None;
            it.g.new_path();
            Ok(())
        }),
        ("copypage", |_| Ok(())),
        ("shfill", |it| it.pop().map(|_| ())),
        // Images.
        ("image", |it| {
            if let Some(Obj::Dict(_)) = it.ostack.last() {
                let d = it.pop_dict()?;
                return image_dict(it, &d, None);
            }
            let src = it.pop()?;
            let m = matrix_of(&it.pop_array()?)?;
            let bps = it.pop_int()?.max(1) as usize;
            let h = it.pop_int()?.max(0) as usize;
            let w = it.pop_int()?.max(0) as usize;
            image(it, w, h, bps, m, vec![src], named("DeviceGray"), None, None)
        }),
        ("imagemask", |it| {
            if let Some(Obj::Dict(_)) = it.ostack.last() {
                let d = it.pop_dict()?;
                return image_dict(it, &d, Some(true));
            }
            let src = it.pop()?;
            let m = matrix_of(&it.pop_array()?)?;
            let polarity = it.pop_bool()?;
            let h = it.pop_int()?.max(0) as usize;
            let w = it.pop_int()?.max(0) as usize;
            image(
                it,
                w,
                h,
                1,
                m,
                vec![src],
                named("DeviceGray"),
                Some(polarity),
                None,
            )
        }),
        ("colorimage", |it| {
            let ncomp = it.pop_int()?.clamp(1, 4) as usize;
            let multi = it.pop_bool()?;
            let mut sources = Vec::new();
            for _ in 0..if multi { ncomp } else { 1 } {
                sources.push(it.pop()?);
            }
            sources.reverse();
            let m = matrix_of(&it.pop_array()?)?;
            let bps = it.pop_int()?.max(1) as usize;
            let h = it.pop_int()?.max(0) as usize;
            let w = it.pop_int()?.max(0) as usize;
            let space = named(match ncomp {
                3 => "DeviceRGB",
                4 => "DeviceCMYK",
                _ => "DeviceGray",
            });
            image(it, w, h, bps, m, sources, space, None, None)
        }),
    ]
}
