//! Enhanced Metafiles (`.emf`), drawn by an interpreter written here on
//! `tiny-skia`, as `wmf` does for the older format ("[MS-EMF]"). The records
//! are 32-bit and carry a world transform, paths and clipping; what is drawn:
//! pens (solid, dashed, user style, caps, joins), brushes (solid, null,
//! hatched, DIB pattern), polygons, polylines, Béziers, `PolyDraw`,
//! rectangles, rounded rectangles, ellipses, arcs, pies, chords, paths
//! (`BeginPath` ... `FillPath`/`StrokePath`), bitmaps (`BitBlt`, `StretchBlt`,
//! `StretchDIBits`, copy only), the window/viewport and the world transform,
//! rectangular clipping. Text is **not** drawn (no platform fonts: the picture
//! says so, `ViewerNote::MissingFonts`); EMF+ records (in comments) are not
//! read -- an "EMF+ only" file is blank.
//!
//! The picture's area is the header's frame (0.01 mm) on the reference device
//! it names (`szlDevice` / `szlMillimeters`), as `PlayEnhMetaFile` places it.

use ::image::DynamicImage;
use resvg::tiny_skia::{
    FillRule, FilterQuality, LineCap, LineJoin, Mask, Paint, Path, PathBuilder, Pattern, Pixmap,
    PixmapPaint, Rect, SpreadMode, Stroke, StrokeDash, Transform,
};

use super::super::ViewerNote;
use super::wmf::{dib_pixmap, ellipse_path, hatch_tile, rect_path, round_rect_path, sane, Brush};
use crate::error::ForensicsError;

/// The picture's longer side, in pixels.
const SIDE: f32 = 1024.0;
const MAX_RECORDS: usize = 4_000_000;
const MAX_OBJECTS: usize = 65_536;
const MAX_SAVED: usize = 256;
const ARC_STEPS: usize = 96;
const MAX_BITMAPS: usize = 256;

/// Whether `head` starts an Enhanced Metafile: header record, `" EMF"`.
pub(super) fn is_emf(head: &[u8]) -> bool {
    le32(head, 0) == Some(1) && head.get(40..44) == Some(b" EMF") && le32(head, 4) >= Some(88)
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn i32_at(b: &[u8], at: usize) -> Option<i32> {
    le32(b, at).map(|v| v as i32)
}

fn f32_at(b: &[u8], at: usize) -> Option<f32> {
    le32(b, at).map(f32::from_bits).filter(|v| v.is_finite())
}

fn i16_at(b: &[u8], at: usize) -> Option<i16> {
    Some(i16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn colorref(b: &[u8], at: usize) -> Option<[u8; 3]> {
    let c = b.get(at..at + 3)?;
    Some([c[0], c[1], c[2]])
}

/// A 2 x 3 matrix in GDI's row-vector convention: `(x, y)` becomes
/// `(x * m11 + y * m21 + dx, x * m12 + y * m22 + dy)`.
#[derive(Clone, Copy)]
struct Xform {
    m11: f32,
    m12: f32,
    m21: f32,
    m22: f32,
    dx: f32,
    dy: f32,
}

impl Xform {
    const IDENTITY: Xform = Xform {
        m11: 1.0,
        m12: 0.0,
        m21: 0.0,
        m22: 1.0,
        dx: 0.0,
        dy: 0.0,
    };

    /// `self` applied first, then `then`.
    fn then(self, then: Xform) -> Xform {
        Xform {
            m11: self.m11 * then.m11 + self.m12 * then.m21,
            m12: self.m11 * then.m12 + self.m12 * then.m22,
            m21: self.m21 * then.m11 + self.m22 * then.m21,
            m22: self.m21 * then.m12 + self.m22 * then.m22,
            dx: self.dx * then.m11 + self.dy * then.m21 + then.dx,
            dy: self.dx * then.m12 + self.dy * then.m22 + then.dy,
        }
    }

    fn from_record(b: &[u8], at: usize) -> Option<Xform> {
        Some(Xform {
            m11: f32_at(b, at)?,
            m12: f32_at(b, at + 4)?,
            m21: f32_at(b, at + 8)?,
            m22: f32_at(b, at + 12)?,
            dx: f32_at(b, at + 16)?,
            dy: f32_at(b, at + 20)?,
        })
    }

    fn transform(self) -> Transform {
        Transform::from_row(self.m11, self.m12, self.m21, self.m22, self.dx, self.dy)
    }

    /// Pixels per logical unit.
    fn scale(self) -> f32 {
        (self.m11 * self.m22 - self.m12 * self.m21).abs().sqrt()
    }
}

#[derive(Clone)]
struct Pen {
    style: u32,
    /// Logical units; 0 is one pixel.
    width: f32,
    color: [u8; 3],
    cap: LineCap,
    join: LineJoin,
    dashes: Vec<f32>,
}

#[derive(Clone)]
enum Object {
    Pen(Pen),
    Brush(Brush),
    Other,
}

#[derive(Clone)]
struct State {
    map_mode: u32,
    win_org: (f32, f32),
    win_ext: (f32, f32),
    vp_org: (f32, f32),
    vp_ext: (f32, f32),
    world: Xform,
    pen: Pen,
    brush: Brush,
    even_odd: bool,
    opaque_bk: bool,
    bk: [u8; 3],
    miter: f32,
    clockwise: bool,
    dc_pen: [u8; 3],
    dc_brush: [u8; 3],
    clip: Option<Vec<Rect>>,
}

struct Player {
    pixmap: Pixmap,
    /// Reference device pixels per millimetre.
    dpmm: (f32, f32),
    /// Device origin of the canvas and its scale.
    origin: (f32, f32),
    scale: f32,
    state: State,
    saved: Vec<State>,
    objects: Vec<Option<Object>>,
    at: (f32, f32),
    path: Option<PathBuilder>,
    text_skipped: bool,
    bitmaps: usize,
}

fn black_pen() -> Pen {
    Pen {
        style: 0,
        width: 0.0,
        color: [0, 0, 0],
        cap: LineCap::Round,
        join: LineJoin::Round,
        dashes: Vec::new(),
    }
}

pub(super) fn decode(
    bytes: &[u8],
    notes: &mut Vec<ViewerNote>,
) -> Result<DynamicImage, ForensicsError> {
    let err = |m: &str| ForensicsError::Viewer(format!("EMF : {m}"));
    if !is_emf(bytes) {
        return Err(err("en-tête invalide"));
    }
    let r = |o: usize| i32_at(bytes, o).unwrap_or(0) as f32;
    let (bounds, frame) = ((r(8), r(12), r(16), r(20)), (r(24), r(28), r(32), r(36)));
    let dev = (r(72), r(76));
    let mm = (r(80), r(84));
    let dpmm = (
        if dev.0 > 0.0 && mm.0 > 0.0 {
            dev.0 / mm.0
        } else {
            3.2
        },
        if dev.1 > 0.0 && mm.1 > 0.0 {
            dev.1 / mm.1
        } else {
            3.2
        },
    );
    // The picture's rectangle in device pixels: the frame, else the bounds.
    let (left, top, width, height) = if frame.2 > frame.0 && frame.3 > frame.1 {
        (
            frame.0 / 100.0 * dpmm.0,
            frame.1 / 100.0 * dpmm.1,
            (frame.2 - frame.0) / 100.0 * dpmm.0,
            (frame.3 - frame.1) / 100.0 * dpmm.1,
        )
    } else if bounds.2 >= bounds.0 && bounds.3 >= bounds.1 {
        (
            bounds.0,
            bounds.1,
            bounds.2 - bounds.0 + 1.0,
            bounds.3 - bounds.1 + 1.0,
        )
    } else {
        return Err(err("taille nulle"));
    };
    if !(width.is_finite() && height.is_finite()) || width < 0.001 || height < 0.001 {
        return Err(err("taille nulle"));
    }
    let scale = SIDE / width.max(height);
    let pixmap = Pixmap::new(
        (width * scale).round().max(1.0) as u32,
        (height * scale).round().max(1.0) as u32,
    )
    .ok_or_else(|| err("taille invalide"))?;
    let state = State {
        map_mode: 1,
        win_org: (0.0, 0.0),
        win_ext: (1.0, 1.0),
        vp_org: (0.0, 0.0),
        vp_ext: (1.0, 1.0),
        world: Xform::IDENTITY,
        pen: black_pen(),
        brush: Brush::Solid([255, 255, 255]),
        even_odd: true,
        opaque_bk: true,
        bk: [255, 255, 255],
        miter: 10.0,
        clockwise: false,
        dc_pen: [0, 0, 0],
        dc_brush: [255, 255, 255],
        clip: None,
    };
    let mut player = Player {
        pixmap,
        dpmm,
        origin: (left, top),
        scale,
        state,
        saved: Vec::new(),
        objects: Vec::new(),
        at: (0.0, 0.0),
        path: None,
        text_skipped: false,
        bitmaps: 0,
    };
    let mut at = 0usize;
    for _ in 0..MAX_RECORDS {
        let (Some(kind), Some(size)) = (le32(bytes, at), le32(bytes, at + 4)) else {
            break;
        };
        let size = size as usize;
        let Some(end) = at.checked_add(size) else {
            break;
        };
        if size < 8 || end > bytes.len() {
            break;
        }
        if kind == 14 {
            break;
        }
        // tiny-skia indexes its coverage runs without checking a path of absurd
        // size (a damaged record): a panic there costs the record, not the file.
        let record = &bytes[at..end];
        let _ =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| player.record(kind, record)));
        at = end;
    }
    if player.text_skipped {
        notes.push(ViewerNote::MissingFonts);
    }
    let (w, h) = (player.pixmap.width(), player.pixmap.height());
    let mut rgba = Vec::with_capacity(player.pixmap.pixels().len() * 4);
    for px in player.pixmap.pixels() {
        let c = px.demultiply();
        rgba.extend([c.red(), c.green(), c.blue(), c.alpha()]);
    }
    let img = ::image::RgbaImage::from_raw(w, h, rgba).ok_or_else(|| err("image invalide"))?;
    Ok(DynamicImage::ImageRgba8(img))
}

impl Player {
    /// Logical to canvas pixels: world, then page to device, then the canvas.
    fn full(&self) -> Xform {
        let s = &self.state;
        let safe = |v: f32| if v == 0.0 { 1.0 } else { v };
        // The fixed map modes are millimetres on the reference device, y up.
        let fixed = |mm_per_unit: f32| (self.dpmm.0 * mm_per_unit, -self.dpmm.1 * mm_per_unit);
        let (sx, sy) = match s.map_mode {
            2 => fixed(0.1),
            3 => fixed(0.01),
            4 => fixed(0.254),
            5 => fixed(0.0254),
            6 => fixed(25.4 / 1440.0),
            7 | 8 => (
                safe(s.vp_ext.0) / safe(s.win_ext.0),
                safe(s.vp_ext.1) / safe(s.win_ext.1),
            ),
            _ => (1.0, 1.0),
        };
        let page_to_device = if s.map_mode == 1 {
            Xform::IDENTITY
        } else {
            Xform {
                m11: sx,
                m12: 0.0,
                m21: 0.0,
                m22: sy,
                dx: s.vp_org.0 - s.win_org.0 * sx,
                dy: s.vp_org.1 - s.win_org.1 * sy,
            }
        };
        let to_canvas = Xform {
            m11: self.scale,
            m12: 0.0,
            m21: 0.0,
            m22: self.scale,
            dx: -self.origin.0 * self.scale,
            dy: -self.origin.1 * self.scale,
        };
        s.world.then(page_to_device).then(to_canvas)
    }

    fn create(&mut self, index: u32, o: Object) {
        let i = index as usize;
        if index == 0 || i >= MAX_OBJECTS {
            return;
        }
        if self.objects.len() <= i {
            self.objects.resize(i + 1, None);
        }
        self.objects[i] = Some(o);
    }

    fn select(&mut self, index: u32) {
        if index & 0x8000_0000 != 0 {
            let gray = |v: u8| Brush::Solid([v, v, v]);
            match index & 0x7FFF_FFFF {
                0 => self.state.brush = gray(255),
                1 => self.state.brush = gray(0xC0),
                2 => self.state.brush = gray(0x80),
                3 => self.state.brush = gray(0x40),
                4 => self.state.brush = gray(0),
                5 => self.state.brush = Brush::Null,
                6 => {
                    self.state.pen = Pen {
                        color: [255, 255, 255],
                        ..black_pen()
                    }
                }
                7 => self.state.pen = black_pen(),
                8 => {
                    self.state.pen = Pen {
                        style: 5,
                        ..black_pen()
                    }
                }
                18 => self.state.brush = Brush::Solid(self.state.dc_brush),
                19 => {
                    self.state.pen = Pen {
                        color: self.state.dc_pen,
                        ..black_pen()
                    }
                }
                _ => {}
            }
            return;
        }
        match self.objects.get(index as usize).and_then(Option::as_ref) {
            Some(Object::Pen(p)) => self.state.pen = p.clone(),
            Some(Object::Brush(b)) => self.state.brush = b.clone(),
            _ => {}
        }
    }

    fn record(&mut self, kind: u32, r: &[u8]) {
        let f = |at: usize| i32_at(r, at).unwrap_or(0) as f32;
        let u = |at: usize| le32(r, at).unwrap_or(0);
        match kind {
            // Window, viewport, map mode.
            9 => self.state.win_ext = (f(8), f(12)),
            10 => self.state.win_org = (f(8), f(12)),
            11 => self.state.vp_ext = (f(8), f(12)),
            12 => self.state.vp_org = (f(8), f(12)),
            17 => self.state.map_mode = u(8),
            18 => self.state.opaque_bk = u(8) == 2,
            19 => self.state.even_odd = u(8) != 2,
            24 => {}
            25 => {
                if let Some(c) = colorref(r, 8) {
                    self.state.bk = c;
                }
            }
            57 => self.state.clockwise = u(8) == 2,
            58 => self.state.miter = f32_at(r, 8).unwrap_or(10.0).max(1.0),
            122 => {
                if let Some(c) = colorref(r, 8) {
                    self.state.dc_brush = c;
                }
            }
            123 => {
                if let Some(c) = colorref(r, 8) {
                    self.state.dc_pen = c;
                }
            }
            // DC.
            33 => {
                if self.saved.len() < MAX_SAVED {
                    self.saved.push(self.state.clone());
                }
            }
            34 => {
                let n = i32_at(r, 8).unwrap_or(-1);
                let pops = if n < 0 { n.unsigned_abs() as usize } else { 1 };
                for _ in 0..pops.min(MAX_SAVED) {
                    if let Some(s) = self.saved.pop() {
                        self.state = s;
                    }
                }
            }
            35 => {
                if let Some(x) = Xform::from_record(r, 8) {
                    self.state.world = x;
                }
            }
            36 => {
                if let Some(x) = Xform::from_record(r, 8) {
                    let w = self.state.world;
                    self.state.world = match u(32) {
                        1 => Xform::IDENTITY,
                        2 => x.then(w),
                        3 => w.then(x),
                        4 => x,
                        _ => w,
                    };
                }
            }
            37 => self.select(u(8)),
            40 => {
                if let Some(slot) = self.objects.get_mut(u(8) as usize) {
                    *slot = None;
                }
            }
            // Objects.
            38 => {
                // CreatePen: handle, style, width (x, y), colour.
                if let Some(c) = colorref(r, 24) {
                    let pen = Pen {
                        style: u(12) & 0xF,
                        width: f(16).abs(),
                        color: c,
                        ..black_pen()
                    };
                    self.create(u(8), Object::Pen(pen));
                }
            }
            95 => self.create_ext_pen(r),
            39 => {
                let brush = match (u(12), colorref(r, 16)) {
                    (0, Some(c)) => Brush::Solid(c),
                    (2, Some(c)) => Brush::Hatch(u(20) as u16, c),
                    (1, _) => Brush::Null,
                    _ => Brush::Solid([128, 128, 128]),
                };
                self.create(u(8), Object::Brush(brush));
            }
            94 => {
                let brush = bitmap_at(r, 12, 16, 20, 24)
                    .and_then(|dib| dib_pixmap(&dib))
                    .map_or(Brush::Solid([128, 128, 128]), Brush::Pattern);
                self.create(u(8), Object::Brush(brush));
            }
            49 | 82 | 93 => self.create(u(8), Object::Other),
            // Position and lines.
            27 => {
                self.at = (f(8), f(12));
                let (x, y) = self.map(self.at);
                if let Some(pb) = self.path.as_mut() {
                    pb.move_to(x, y);
                }
            }
            54 => {
                let to = (f(8), f(12));
                let mut pb = PathBuilder::new();
                pb.move_to(self.at.0, self.at.1);
                pb.line_to(to.0, to.1);
                if let Some(path) = pb.finish() {
                    self.emit(path, false, true);
                }
                self.at = to;
            }
            // Polygons, polylines, Béziers.
            2..=6 => self.poly(kind, r, false),
            85..=89 => self.poly(kind - 83, r, true),
            7 | 8 => self.poly_poly(kind, r, false),
            90 | 91 => self.poly_poly(kind - 83, r, true),
            56 => self.poly_draw(r, false),
            92 => self.poly_draw(r, true),
            // Shapes.
            42..=44 => {
                let (l, t, rr, b) = (f(8), f(12), f(16), f(20));
                let path = match kind {
                    43 => rect_path((l, t), (rr, b)),
                    42 => ellipse_path((l, t), (rr, b)),
                    _ => round_rect_path((l, t), (rr, b), f(24).abs() / 2.0, f(28).abs() / 2.0),
                };
                if let Some(path) = path {
                    self.emit(path, true, true);
                }
            }
            45..=47 | 55 => {
                let (l, t, rr, b) = (f(8), f(12), f(16), f(20));
                self.arc(kind, (l, t, rr, b), (f(24), f(28)), (f(32), f(36)));
            }
            41 => self.angle_arc(r),
            // Paths.
            59 => self.path = Some(PathBuilder::new()),
            60 => {}
            61 => {
                if let Some(pb) = self.path.as_mut() {
                    pb.close();
                }
            }
            62..=64 => {
                if let Some(path) = self.path.take().and_then(PathBuilder::finish) {
                    if kind != 64 {
                        self.fill_canvas(&path);
                    }
                    if kind != 62 {
                        self.stroke_canvas(&path);
                    }
                }
            }
            67 => {
                // SelectClipPath: the path's bounds as a rectangular clip.
                if let Some(path) = self.path.take().and_then(PathBuilder::finish) {
                    self.state.clip = Some(vec![path.bounds()]);
                }
            }
            68 | 69 => self.path = None,
            // Clipping.
            29 | 30 => {
                let rect = (f(8), f(12), f(16), f(20));
                if let Some(rc) = rect_path((rect.0, rect.1), (rect.2, rect.3)) {
                    let rc = rc.transform(self.full().transform());
                    if let Some(rc) = rc {
                        if kind == 30 {
                            let b = rc.bounds();
                            self.state.clip = Some(match self.state.clip.take() {
                                Some(old) => old.iter().filter_map(|o| intersect(*o, b)).collect(),
                                None => vec![b],
                            });
                        }
                    }
                }
            }
            75 => self.ext_select_clip(r),
            // Bitmaps.
            76 | 77 => {
                let bitmap = bitmap_at(r, 84, 88, 92, 96);
                let rop = u(40);
                let src = (kind == 77).then(|| (f(44), f(48), f(100), f(104)));
                self.bitmap(bitmap, rop, (f(24), f(28), f(32), f(36)), src);
            }
            81 => {
                let bitmap = bitmap_at(r, 48, 52, 56, 60);
                let rop = u(68);
                self.bitmap(
                    bitmap,
                    rop,
                    (f(24), f(28), f(72), f(76)),
                    Some((f(32), f(36), f(40), f(44))),
                );
            }
            83 | 84 | 108 => self.text_skipped = true,
            _ => {}
        }
    }

    fn create_ext_pen(&mut self, r: &[u8]) {
        let u = |at: usize| le32(r, at).unwrap_or(0);
        let (style, width) = (u(28), u(32) as f32);
        let color = colorref(r, 40).unwrap_or([0, 0, 0]);
        let entries = u(48) as usize;
        let mut pen = Pen {
            style: style & 0xF,
            width,
            color,
            cap: match style & 0xF00 {
                0x100 => LineCap::Square,
                0x200 => LineCap::Butt,
                _ => LineCap::Round,
            },
            join: match style & 0xF000 {
                0x1000 => LineJoin::Bevel,
                0x2000 => LineJoin::Miter,
                _ => LineJoin::Round,
            },
            dashes: Vec::new(),
        };
        if pen.style == 7 {
            pen.dashes = (0..entries.min(16))
                .filter_map(|k| le32(r, 52 + k * 4))
                .map(|v| v as f32)
                .collect();
        }
        // The bitmap and hatch fill of a geometric pen are not reproduced:
        // its colour is.
        self.create(u(8), Object::Pen(pen));
    }

    /// A logical point on the canvas.
    fn map(&self, p: (f32, f32)) -> (f32, f32) {
        let x = self.full();
        (
            p.0 * x.m11 + p.1 * x.m21 + x.dx,
            p.0 * x.m12 + p.1 * x.m22 + x.dy,
        )
    }

    /// Draws or records `path` (logical coordinates).
    fn emit(&mut self, path: Path, fill: bool, stroke: bool) {
        let Some(path) = path.transform(self.full().transform()) else {
            return;
        };
        if let Some(pb) = self.path.as_mut() {
            pb.push_path(&path);
            return;
        }
        if fill {
            self.fill_canvas(&path);
        }
        if stroke {
            self.stroke_canvas(&path);
        }
    }

    fn mask(&self) -> Option<Mask> {
        let rects = self.state.clip.as_ref()?;
        let mut mask = Mask::new(self.pixmap.width(), self.pixmap.height())?;
        for r in rects {
            mask.fill_path(
                &PathBuilder::from_rect(*r),
                FillRule::Winding,
                false,
                Transform::identity(),
            );
        }
        Some(mask)
    }

    fn fill_canvas(&mut self, path: &Path) {
        if !sane(path) {
            return;
        }
        let rule = if self.state.even_odd {
            FillRule::EvenOdd
        } else {
            FillRule::Winding
        };
        let mask = self.mask();
        let mut paint = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        let tile;
        match self.state.brush.clone() {
            Brush::Null => return,
            Brush::Solid([r, g, b]) => paint.set_color_rgba8(r, g, b, 255),
            Brush::Hatch(style, color) => {
                if self.state.opaque_bk {
                    let [br, bg, bb] = self.state.bk;
                    paint.set_color_rgba8(br, bg, bb, 255);
                    self.pixmap
                        .fill_path(path, &paint, rule, Transform::identity(), mask.as_ref());
                }
                tile = hatch_tile(style, color);
                paint.shader = Pattern::new(
                    tile.as_ref(),
                    SpreadMode::Repeat,
                    FilterQuality::Nearest,
                    1.0,
                    Transform::identity(),
                );
            }
            Brush::Pattern(p) => {
                tile = p;
                paint.shader = Pattern::new(
                    tile.as_ref(),
                    SpreadMode::Repeat,
                    FilterQuality::Nearest,
                    1.0,
                    Transform::identity(),
                );
            }
        }
        self.pixmap
            .fill_path(path, &paint, rule, Transform::identity(), mask.as_ref());
    }

    fn stroke_canvas(&mut self, path: &Path) {
        if !sane(path) {
            return;
        }
        let pen = self.state.pen.clone();
        if pen.style == 5 {
            return;
        }
        let scale = self.full().scale();
        // A width of 0 is one pixel; so is anything thinner.
        let width = (pen.width * scale).max(1.0);
        let pattern: Vec<f32> = match pen.style {
            1 => vec![18.0, 6.0],
            2 => vec![3.0, 3.0],
            3 => vec![9.0, 6.0, 3.0, 6.0],
            4 => vec![9.0, 3.0, 3.0, 3.0, 3.0, 3.0],
            7 => pen.dashes.iter().map(|d| d * scale).collect(),
            _ => Vec::new(),
        };
        let unit = if pen.style == 7 { 1.0 } else { width };
        let dash = StrokeDash::new(pattern.iter().map(|d| (d * unit).max(0.1)).collect(), 0.0);
        let stroke = Stroke {
            width,
            miter_limit: self.state.miter,
            line_cap: pen.cap,
            line_join: pen.join,
            dash,
        };
        let mut paint = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        paint.set_color_rgba8(pen.color[0], pen.color[1], pen.color[2], 255);
        let mask = self.mask();
        self.pixmap
            .stroke_path(path, &paint, &stroke, Transform::identity(), mask.as_ref());
    }

    /// Polygon / polyline / Bézier records: 0x18 bytes of header, `count`,
    /// then the points (32-bit, or 16-bit when `short`).
    fn poly(&mut self, kind: u32, r: &[u8], short: bool) {
        let count = le32(r, 24).unwrap_or(0) as usize;
        let pts = points(r, 28, count, short);
        if pts.is_empty() {
            return;
        }
        let mut pb = PathBuilder::new();
        match kind {
            // PolyBezier: a move then triples.
            2 => {
                pb.move_to(pts[0].0, pts[0].1);
                for c in pts[1..].chunks_exact(3) {
                    pb.cubic_to(c[0].0, c[0].1, c[1].0, c[1].1, c[2].0, c[2].1);
                }
            }
            // PolyBezierTo from the current position.
            5 => {
                pb.move_to(self.at.0, self.at.1);
                for c in pts.chunks_exact(3) {
                    pb.cubic_to(c[0].0, c[0].1, c[1].0, c[1].1, c[2].0, c[2].1);
                }
                self.at = *pts.last().unwrap_or(&self.at);
            }
            6 => {
                pb.move_to(self.at.0, self.at.1);
                for p in &pts {
                    pb.line_to(p.0, p.1);
                }
                self.at = *pts.last().unwrap_or(&self.at);
            }
            _ => {
                pb.move_to(pts[0].0, pts[0].1);
                for p in &pts[1..] {
                    pb.line_to(p.0, p.1);
                }
                if kind == 3 {
                    pb.close();
                }
            }
        }
        if let Some(path) = pb.finish() {
            self.emit(path, kind == 3, true);
        }
    }

    /// `PolyPolyline` / `PolyPolygon`: bounds, polygon count, point count, the
    /// counts, the points.
    fn poly_poly(&mut self, kind: u32, r: &[u8], short: bool) {
        let n = le32(r, 24).unwrap_or(0) as usize;
        let total = le32(r, 28).unwrap_or(0) as usize;
        if n > r.len() / 4 {
            return;
        }
        let counts: Vec<usize> = (0..n)
            .filter_map(|k| le32(r, 32 + 4 * k).map(|c| c as usize))
            .collect();
        let pts = points(r, 32 + 4 * n, total, short);
        let mut pb = PathBuilder::new();
        let mut at = 0usize;
        for c in counts {
            let Some(chunk) = pts.get(at..at.saturating_add(c)) else {
                break;
            };
            at += c;
            let Some((first, rest)) = chunk.split_first() else {
                continue;
            };
            pb.move_to(first.0, first.1);
            for p in rest {
                pb.line_to(p.0, p.1);
            }
            if kind == 8 {
                pb.close();
            }
        }
        if let Some(path) = pb.finish() {
            self.emit(path, kind == 8, true);
        }
    }

    /// `PolyDraw`: points, then one type byte each.
    fn poly_draw(&mut self, r: &[u8], short: bool) {
        let count = le32(r, 24).unwrap_or(0) as usize;
        let pts = points(r, 28, count, short);
        let types_at = 28 + count * if short { 4 } else { 8 };
        let mut pb = PathBuilder::new();
        let mut i = 0;
        let mut open = false;
        while i < pts.len() {
            let Some(&t) = r.get(types_at + i) else { break };
            let p = pts[i];
            match t & !1 {
                6 => {
                    pb.move_to(p.0, p.1);
                    open = true;
                }
                2 => {
                    if !open {
                        pb.move_to(self.at.0, self.at.1);
                        open = true;
                    }
                    pb.line_to(p.0, p.1);
                }
                4 => {
                    if !open {
                        pb.move_to(self.at.0, self.at.1);
                        open = true;
                    }
                    if let (Some(&b), Some(&c)) = (pts.get(i + 1), pts.get(i + 2)) {
                        pb.cubic_to(p.0, p.1, b.0, b.1, c.0, c.1);
                        i += 2;
                    }
                }
                _ => {}
            }
            if t & 1 != 0 {
                pb.close();
            }
            self.at = pts[i.min(pts.len() - 1)];
            i += 1;
        }
        if let Some(path) = pb.finish() {
            self.emit(path, false, true);
        }
    }

    /// Arc, Chord, Pie, ArcTo: bounding box, start point, end point; drawn
    /// counter-clockwise on the screen unless `SetArcDirection` says otherwise.
    fn arc(&mut self, kind: u32, b: (f32, f32, f32, f32), start: (f32, f32), end: (f32, f32)) {
        let (l, t, r, bt) = (b.0.min(b.2), b.1.min(b.3), b.0.max(b.2), b.1.max(b.3));
        let (cx, cy) = ((l + r) / 2.0, (t + bt) / 2.0);
        let (rx, ry) = ((r - l) / 2.0, (bt - t) / 2.0);
        if rx <= 0.0 || ry <= 0.0 {
            return;
        }
        let angle = |p: (f32, f32)| ((p.1 - cy) / ry).atan2((p.0 - cx) / rx);
        let (a0, a1) = (angle(start), angle(end));
        // Direction as seen: the map flips y when it is "y up".
        let flipped = self.full().m22 * self.full().m11 < 0.0;
        let mut ccw = !self.state.clockwise;
        if flipped {
            ccw = !ccw;
        }
        let tau = std::f32::consts::TAU;
        let mut sweep = a1 - a0;
        if ccw {
            if sweep >= 0.0 {
                sweep -= tau;
            }
        } else if sweep <= 0.0 {
            sweep += tau;
        }
        if (a1 - a0).abs() < 1e-6 {
            sweep = if ccw { -tau } else { tau };
        }
        let mut pb = PathBuilder::new();
        for k in 0..=ARC_STEPS {
            let a = a0 + sweep * k as f32 / ARC_STEPS as f32;
            let (x, y) = (cx + rx * a.cos(), cy + ry * a.sin());
            if k == 0 {
                if kind == 55 {
                    pb.move_to(self.at.0, self.at.1);
                    pb.line_to(x, y);
                } else {
                    pb.move_to(x, y);
                }
            } else {
                pb.line_to(x, y);
            }
        }
        if kind == 47 {
            pb.line_to(cx, cy);
        }
        if kind == 46 || kind == 47 {
            pb.close();
        }
        self.at = (cx + rx * (a0 + sweep).cos(), cy + ry * (a0 + sweep).sin());
        if let Some(path) = pb.finish() {
            self.emit(path, kind == 46 || kind == 47, true);
        }
    }

    /// `AngleArc`: centre, radius, start angle, sweep (degrees).
    fn angle_arc(&mut self, r: &[u8]) {
        let (Some(x), Some(y), Some(rad), Some(a0), Some(sw)) = (
            i32_at(r, 8),
            i32_at(r, 12),
            le32(r, 16),
            f32_at(r, 20),
            f32_at(r, 24),
        ) else {
            return;
        };
        let (cx, cy, rad) = (x as f32, y as f32, rad as f32);
        let mut pb = PathBuilder::new();
        pb.move_to(self.at.0, self.at.1);
        for k in 0..=ARC_STEPS {
            let a = (a0 + sw * k as f32 / ARC_STEPS as f32).to_radians();
            // Counter-clockwise angles with y up.
            pb.line_to(cx + rad * a.cos(), cy - rad * a.sin());
        }
        if let Some(path) = pb.finish() {
            self.emit(path, false, true);
        }
    }

    /// `ExtSelectClipRgn`: a region of rectangles, or none (the clip is lifted).
    fn ext_select_clip(&mut self, r: &[u8]) {
        let bytes = le32(r, 8).unwrap_or(0) as usize;
        let mode = le32(r, 12).unwrap_or(0);
        if bytes == 0 {
            if mode == 5 {
                self.state.clip = None;
            }
            return;
        }
        // RGNDATAHEADER: size, type, count, size, bounds; then the rectangles
        // (device units).
        let count = le32(r, 20).unwrap_or(0) as usize;
        let mut rects = Vec::new();
        for k in 0..count.min(4096) {
            let at = 16 + 32 + k * 16;
            let (Some(l), Some(t), Some(rr), Some(b)) = (
                i32_at(r, at),
                i32_at(r, at + 4),
                i32_at(r, at + 8),
                i32_at(r, at + 12),
            ) else {
                break;
            };
            let to = |x: i32, y: i32| {
                (
                    (x as f32 - self.origin.0) * self.scale,
                    (y as f32 - self.origin.1) * self.scale,
                )
            };
            let (a, c) = (to(l, t), to(rr, b));
            if let Some(rect) = Rect::from_ltrb(a.0, a.1, c.0, c.1) {
                rects.push(rect);
            }
        }
        if mode == 5 {
            self.state.clip = Some(rects);
        } else if mode == 1 {
            // RGN_AND.
            let old = self.state.clip.take();
            self.state.clip = Some(match old {
                Some(old) => old
                    .iter()
                    .flat_map(|o| rects.iter().filter_map(move |n| intersect(*o, *n)))
                    .collect(),
                None => rects,
            });
        }
    }

    /// A bitmap into the destination rectangle (logical units), `src` being
    /// the part of it to use: x, y, width, height.
    fn bitmap(
        &mut self,
        dib: Option<Vec<u8>>,
        rop: u32,
        dest: (f32, f32, f32, f32),
        src: Option<(f32, f32, f32, f32)>,
    ) {
        if self.bitmaps >= MAX_BITMAPS || (rop != 0x00CC_0020 && rop != 0x0033_0008) {
            return;
        }
        self.bitmaps += 1;
        let Some(mut tile) = dib.as_deref().and_then(dib_pixmap) else {
            return;
        };
        if let Some((sx, sy, sw, sh)) = src {
            if sw > 0.0 && sh > 0.0 {
                tile = crop(&tile, sx as i64, sy as i64, sw as i64, sh as i64).unwrap_or(tile);
            }
        }
        if rop == 0x0033_0008 {
            for px in tile.pixels_mut() {
                *px = resvg::tiny_skia::PremultipliedColorU8::from_rgba(
                    255 - px.red(),
                    255 - px.green(),
                    255 - px.blue(),
                    px.alpha(),
                )
                .unwrap_or(*px);
            }
        }
        let (w, h) = (tile.width() as f32, tile.height() as f32);
        if w <= 0.0 || h <= 0.0 || dest.2 == 0.0 || dest.3 == 0.0 {
            return;
        }
        // Source pixels onto the destination rectangle, then the map.
        let to_dest = Xform {
            m11: dest.2 / w,
            m12: 0.0,
            m21: 0.0,
            m22: dest.3 / h,
            dx: dest.0,
            dy: dest.1,
        };
        let m = to_dest.then(self.full());
        let paint = PixmapPaint {
            quality: FilterQuality::Bilinear,
            ..PixmapPaint::default()
        };
        let mask = self.mask();
        self.pixmap
            .draw_pixmap(0, 0, tile.as_ref(), &paint, m.transform(), mask.as_ref());
    }
}

fn intersect(a: Rect, b: Rect) -> Option<Rect> {
    Rect::from_ltrb(
        a.left().max(b.left()),
        a.top().max(b.top()),
        a.right().min(b.right()),
        a.bottom().min(b.bottom()),
    )
}

fn crop(p: &Pixmap, x: i64, y: i64, w: i64, h: i64) -> Option<Pixmap> {
    let (x0, y0) = (x.max(0), y.max(0));
    let (x1, y1) = (
        (x + w).min(i64::from(p.width())),
        (y + h).min(i64::from(p.height())),
    );
    if x1 <= x0
        || y1 <= y0
        || (x0, y0, x1, y1) == (0, 0, i64::from(p.width()), i64::from(p.height()))
    {
        return None;
    }
    let mut out = Pixmap::new((x1 - x0) as u32, (y1 - y0) as u32)?;
    let out_w = out.width() as usize;
    for yy in y0..y1 {
        for xx in x0..x1 {
            let px = p.pixels()[(yy as usize) * p.width() as usize + xx as usize];
            out.pixels_mut()[((yy - y0) as usize) * out_w + (xx - x0) as usize] = px;
        }
    }
    Some(out)
}

/// The points of a record, `count` of them from `at`.
fn points(r: &[u8], at: usize, count: usize, short: bool) -> Vec<(f32, f32)> {
    let size = if short { 4 } else { 8 };
    (0..count.min(r.len() / size))
        .map_while(|k| {
            let o = at + k * size;
            if short {
                Some((f32::from(i16_at(r, o)?), f32::from(i16_at(r, o + 2)?)))
            } else {
                Some((i32_at(r, o)? as f32, i32_at(r, o + 4)? as f32))
            }
        })
        .collect()
}

/// A bitmap of a record: the info block and the bits, at the offsets and
/// sizes the record gives (from its start), as one DIB.
fn bitmap_at(
    r: &[u8],
    off_bmi: usize,
    cb_bmi: usize,
    off_bits: usize,
    cb_bits: usize,
) -> Option<Vec<u8>> {
    let (ob, cb) = (le32(r, off_bmi)? as usize, le32(r, cb_bmi)? as usize);
    let (od, cd) = (le32(r, off_bits)? as usize, le32(r, cb_bits)? as usize);
    if cb == 0 || cd == 0 {
        return None;
    }
    let mut dib = r.get(ob..ob.checked_add(cb)?)?.to_vec();
    dib.extend(r.get(od..od.checked_add(cd)?)?);
    Some(dib)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut r = kind.to_le_bytes().to_vec();
        r.extend(((8 + body.len()) as u32).to_le_bytes());
        r.extend(body);
        r
    }

    fn i32s(v: &[i32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    /// A 100 x 100 pixel picture on a 100 x 100 device: `before` (records), then
    /// a red rectangle on the left half, with no pen.
    fn red_rectangle_after(before: &[Vec<u8>]) -> Vec<u8> {
        let mut header = i32s(&[0, 0, 99, 99, 0, 0, 2646, 2646]); // bounds, frame
        header.extend(b" EMF");
        header.extend(i32s(&[0x10000, 0, 1, 0, 0, 0, 0, 100, 100, 26, 26]));
        let mut file = record(1, &header);
        file.resize(88, 0);
        file[4..8].copy_from_slice(&88u32.to_le_bytes());
        // CreatePen: handle 1, a null pen.
        let mut pen = i32s(&[1, 5, 0, 0]);
        pen.extend([0, 0, 0, 0]);
        file.extend(record(38, &pen));
        file.extend(record(39, &i32s(&[2, 0, 0x0000_00FF, 0])));
        file.extend(record(37, &i32s(&[1])));
        file.extend(record(37, &i32s(&[2])));
        for r in before {
            file.extend(r);
        }
        file.extend(record(43, &i32s(&[0, 0, 50, 100])));
        file.extend(record(14, &i32s(&[0, 16, 20])));
        file
    }

    fn red_rectangle() -> Vec<u8> {
        red_rectangle_after(&[])
    }

    #[test]
    fn a_rectangle_is_filled_with_the_selected_brush() {
        let mut notes = Vec::new();
        let img = decode(&red_rectangle(), &mut notes).unwrap().to_rgba8();
        assert_eq!(img.width(), 1024);
        assert_eq!(img.get_pixel(256, 512).0, [255, 0, 0, 255], "inside");
        assert_eq!(img.get_pixel(800, 512).0[3], 0, "outside is transparent");
        assert!(notes.is_empty());
    }

    #[test]
    fn an_enhanced_metafile_is_told_by_its_header() {
        assert!(is_emf(&red_rectangle()));
        assert!(!is_emf(b"BM\0\0\0\0\0\0"));
        assert!(!is_emf(&[]));
    }

    #[test]
    fn a_world_transform_moves_the_drawing() {
        // SetWorldTransform: translate by +50 in x.
        let x: Vec<u8> = [1.0f32, 0.0, 0.0, 1.0, 50.0, 0.0]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let f = red_rectangle_after(&[record(35, &x)]);
        let img = decode(&f, &mut Vec::new()).unwrap().to_rgba8();
        assert_eq!(
            img.get_pixel(256, 512).0[3],
            0,
            "the left half is empty now"
        );
        assert_eq!(img.get_pixel(768, 512).0, [255, 0, 0, 255]);
    }

    #[test]
    fn text_is_not_drawn_and_says_so() {
        let f = red_rectangle_after(&[record(84, &[0; 40])]);
        let mut notes = Vec::new();
        decode(&f, &mut notes).unwrap();
        assert!(notes.contains(&ViewerNote::MissingFonts));
    }

    #[test]
    fn damaged_metafiles_never_panic() {
        let good = red_rectangle();
        for cut in 0..good.len() {
            let _ = decode(&good[..cut], &mut Vec::new());
        }
        for at in 0..good.len() {
            for v in [0u8, 0xFF, 0x7F, 0x80] {
                let mut bad = good.clone();
                bad[at] = v;
                let _ = decode(&bad, &mut Vec::new());
            }
        }
    }

    /// `FORENSICS_EMF_DIR`: every `.emf` of the folder draws; `FORENSICS_EMF_OUT`
    /// gets contact sheets (16 pictures on white, 256 px each) to look at.
    #[test]
    #[ignore]
    fn real_metafiles_draw() {
        let Ok(dir) = std::env::var("FORENSICS_EMF_DIR") else {
            return;
        };
        let out = std::env::var("FORENSICS_EMF_OUT").ok();
        let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().collect();
        files.sort_by_key(|e| e.file_name());
        let (mut ok, mut failed, mut n) = (0, 0, 0u32);
        let mut sheet = ::image::RgbaImage::from_pixel(1024, 1024, ::image::Rgba([255; 4]));
        for e in files {
            let name = e.file_name().to_string_lossy().into_owned();
            let bytes = std::fs::read(e.path()).unwrap();
            let started = std::time::Instant::now();
            let mut notes = Vec::new();
            match decode(&bytes, &mut notes) {
                Ok(img) => {
                    ok += 1;
                    println!("{n} {name}: ok {:?} {:?}", started.elapsed(), notes);
                    let small = img.thumbnail(248, 248).to_rgba8();
                    ::image::imageops::overlay(
                        &mut sheet,
                        &small,
                        i64::from((n % 4) * 256 + 4),
                        i64::from(((n / 4) % 4) * 256 + 4),
                    );
                    n += 1;
                    if n % 16 == 0 {
                        if let Some(o) = &out {
                            sheet.save(format!("{o}/sheet_{}.png", n / 16)).unwrap();
                        }
                        sheet = ::image::RgbaImage::from_pixel(1024, 1024, ::image::Rgba([255; 4]));
                    }
                }
                Err(e) => {
                    failed += 1;
                    println!("{name}: {e}");
                }
            }
        }
        if n % 16 != 0 {
            if let Some(o) = &out {
                sheet.save(format!("{o}/sheet_{}.png", n / 16 + 1)).unwrap();
            }
        }
        println!("ok {ok} failed {failed}");
    }
}
