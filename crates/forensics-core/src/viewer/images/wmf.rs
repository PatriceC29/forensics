//! Windows Metafiles (`.wmf`, placeable or not), drawn by an interpreter
//! written here on `tiny-skia` -- never by the platform's GDI. The format is
//! Microsoft's own, published ("[MS-WMF]"); the clip art of Office 97-2003
//! (`CLIPART\*.WMF`, thousands of files) is what it was checked on.
//!
//! A metafile is a list of GDI calls: select a pen and a brush, draw a
//! polygon. What is drawn here: pens and brushes (solid, null, hatched, DIB
//! patterns), polygons, polylines, rectangles, rounded rectangles, ellipses,
//! arcs, pies and chords, and bitmaps (`StretchDIBits`, `DibStretchBlt`,
//! `DibBitBlt`, plain copy). Text is **not** drawn (no platform fonts are
//! used): the picture says so (`ViewerNote::MissingFonts`). Clipping, raster
//! operations other than a copy and palettes are ignored.
//!
//! Every count and size comes from the file and is bounded by the bytes
//! actually there; the picture's own size is only its proportions.

use ::image::DynamicImage;
use resvg::tiny_skia::{
    FillRule, FilterQuality, LineCap, LineJoin, Paint, Path, PathBuilder, Pattern, Pixmap,
    PixmapPaint, Rect, SpreadMode, Stroke, StrokeDash, Transform,
};

use super::super::ViewerNote;
use crate::error::ForensicsError;

/// The picture's longer side, in pixels: a vector drawing has no size of its
/// own worth keeping.
const SIDE: f32 = 1024.0;
/// Records, objects and saved states read at most.
const MAX_RECORDS: usize = 2_000_000;
const MAX_OBJECTS: usize = 8192;
const MAX_SAVED: usize = 256;
/// Points of one polygon at most (a count is 16 bits: the bytes bound it).
const ARC_STEPS: usize = 96;
/// Pixels of one bitmap, and bitmaps drawn, at most.
const MAX_BITMAP_PIXELS: i64 = 16_000_000;
const MAX_BITMAPS: usize = 256;

const PLACEABLE_KEY: u32 = 0x9AC6_CDD7;

/// Whether `head` starts a Windows Metafile: the placeable key, or a plain
/// header (memory or disk metafile, header of nine words, version 1.0 or 3.0).
pub(super) fn is_wmf(head: &[u8]) -> bool {
    let u16_at = |o: usize| head.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    if head.get(..4) == Some(&PLACEABLE_KEY.to_le_bytes()[..]) {
        return true;
    }
    matches!(u16_at(0), Some(1 | 2))
        && u16_at(2) == Some(9)
        && matches!(u16_at(4), Some(0x0100 | 0x0300))
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn i16_at(b: &[u8], at: usize) -> Option<i16> {
    Some(i16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// A `COLORREF` (red, green, blue, 0).
fn colorref(b: &[u8], at: usize) -> Option<[u8; 3]> {
    let c = b.get(at..at + 3)?;
    Some([c[0], c[1], c[2]])
}

#[derive(Clone)]
pub(super) enum Brush {
    Solid([u8; 3]),
    Null,
    Hatch(u16, [u8; 3]),
    Pattern(Pixmap),
}

#[derive(Clone)]
struct Pen {
    style: u16,
    /// Width in logical units (0 = one pixel).
    width: f32,
    color: [u8; 3],
}

enum Object {
    Pen(Pen),
    Brush(Brush),
    Other,
}

#[derive(Clone)]
struct State {
    org: (f32, f32),
    ext: (f32, f32),
    pen: Pen,
    brush: Brush,
    even_odd: bool,
    opaque_bk: bool,
    bk: [u8; 3],
}

struct Canvas {
    pixmap: Pixmap,
    state: State,
    saved: Vec<State>,
    objects: Vec<Option<Object>>,
    at: (f32, f32),
    text_skipped: bool,
    bitmaps: usize,
}

/// The records of a metafile, after its header: `(function, parameters)`.
fn records(b: &[u8], start: usize) -> impl Iterator<Item = (u16, &[u8])> {
    let mut at = start;
    std::iter::from_fn(move || {
        let words = le32(b, at)? as usize;
        let func = le16(b, at + 4)?;
        let end = at.checked_add(words.checked_mul(2)?)?;
        if words < 3 || end > b.len() {
            return None;
        }
        let params = &b[at + 6..end];
        at = end;
        Some((func, params))
    })
    .take(MAX_RECORDS)
}

pub(super) fn decode(
    bytes: &[u8],
    notes: &mut Vec<ViewerNote>,
) -> Result<DynamicImage, ForensicsError> {
    let err = |m: &str| ForensicsError::Viewer(format!("WMF : {m}"));
    // Placeable header: bounding box in logical units.
    let (bbox, start) = if le32(bytes, 0) == Some(PLACEABLE_KEY) {
        let r = |o: usize| i16_at(bytes, o).map(f32::from);
        let bbox = (r(6), r(8), r(10), r(12));
        (
            match bbox {
                (Some(l), Some(t), Some(rr), Some(b)) => Some((l, t, rr - l, b - t)),
                _ => None,
            },
            22,
        )
    } else {
        (None, 0)
    };
    let header_words = le16(bytes, start + 2).ok_or_else(|| err("fichier trop court"))?;
    let body = start + usize::from(header_words) * 2;
    if !is_wmf(&bytes[start..]) || body > bytes.len() {
        return Err(err("en-tête invalide"));
    }
    // The window of a metafile without a placeable header: its first
    // `SetWindowOrg` and `SetWindowExt`.
    let mut org = (0.0, 0.0);
    let mut ext = None;
    for (func, p) in records(bytes, body) {
        match func {
            0x020B => {
                org = (
                    f32::from(i16_at(p, 2).unwrap_or(0)),
                    f32::from(i16_at(p, 0).unwrap_or(0)),
                )
            }
            0x020C if ext.is_none() => {
                ext = Some((
                    f32::from(i16_at(p, 2).unwrap_or(0)),
                    f32::from(i16_at(p, 0).unwrap_or(0)),
                ));
            }
            _ => {}
        }
        if ext.is_some() && matches!(func, 0x0324 | 0x0325 | 0x0538 | 0x041B | 0x0418) {
            break;
        }
    }
    let (frame_org, frame_ext) = match (bbox, ext) {
        (Some((l, t, w, h)), _) if w != 0.0 && h != 0.0 => ((l, t), (w, h)),
        (_, Some(e)) if e.0 != 0.0 && e.1 != 0.0 => (org, e),
        _ => return Err(err("taille nulle")),
    };
    let aspect = frame_ext.0.abs() / frame_ext.1.abs();
    let (width, height) = if aspect >= 1.0 {
        (SIDE, (SIDE / aspect).max(1.0))
    } else {
        ((SIDE * aspect).max(1.0), SIDE)
    };
    let pixmap = Pixmap::new(
        width.round().max(1.0) as u32,
        height.round().max(1.0) as u32,
    )
    .ok_or_else(|| err("taille invalide"))?;
    let state = State {
        org: frame_org,
        ext: frame_ext,
        pen: Pen {
            style: 0,
            width: 0.0,
            color: [0, 0, 0],
        },
        brush: Brush::Solid([255, 255, 255]),
        even_odd: true,
        opaque_bk: true,
        bk: [255, 255, 255],
    };
    let mut canvas = Canvas {
        pixmap,
        state,
        saved: Vec::new(),
        objects: Vec::new(),
        at: (0.0, 0.0),
        text_skipped: false,
        bitmaps: 0,
    };
    for (func, p) in records(bytes, body) {
        if func == 0 {
            break;
        }
        // tiny-skia indexes its coverage runs without checking an absurd path:
        // a panic there costs the record, not the picture.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| canvas.record(func, p)));
    }
    if canvas.text_skipped {
        notes.push(ViewerNote::MissingFonts);
    }
    // tiny-skia holds premultiplied pixels.
    let (w, h) = (canvas.pixmap.width(), canvas.pixmap.height());
    let mut rgba = Vec::with_capacity(canvas.pixmap.pixels().len() * 4);
    for px in canvas.pixmap.pixels() {
        let c = px.demultiply();
        rgba.extend([c.red(), c.green(), c.blue(), c.alpha()]);
    }
    let img = ::image::RgbaImage::from_raw(w, h, rgba).ok_or_else(|| err("image invalide"))?;
    Ok(DynamicImage::ImageRgba8(img))
}

impl Canvas {
    /// A logical point on the canvas.
    fn map(&self, x: f32, y: f32) -> (f32, f32) {
        let s = &self.state;
        let (ex, ey) = (
            if s.ext.0 == 0.0 { 1.0 } else { s.ext.0 },
            if s.ext.1 == 0.0 { 1.0 } else { s.ext.1 },
        );
        (
            (x - s.org.0) / ex * self.pixmap.width() as f32,
            (y - s.org.1) / ey * self.pixmap.height() as f32,
        )
    }

    /// Pixels per logical unit, along x.
    fn unit(&self) -> f32 {
        let ex = if self.state.ext.0 == 0.0 {
            1.0
        } else {
            self.state.ext.0.abs()
        };
        self.pixmap.width() as f32 / ex
    }

    fn point_at(&self, p: &[u8], at: usize) -> Option<(f32, f32)> {
        Some(self.map(f32::from(i16_at(p, at)?), f32::from(i16_at(p, at + 2)?)))
    }

    fn first_free(&mut self) -> Option<usize> {
        if let Some(i) = self.objects.iter().position(Option::is_none) {
            return Some(i);
        }
        (self.objects.len() < MAX_OBJECTS).then(|| {
            self.objects.push(None);
            self.objects.len() - 1
        })
    }

    fn create(&mut self, o: Object) {
        if let Some(i) = self.first_free() {
            self.objects[i] = Some(o);
        }
    }

    fn record(&mut self, func: u16, p: &[u8]) {
        let i = |at: usize| f32::from(i16_at(p, at).unwrap_or(0));
        match func {
            // State.
            0x001E => {
                if self.saved.len() < MAX_SAVED {
                    self.saved.push(self.state.clone());
                }
            }
            0x0127 => {
                let n = i16_at(p, 0).unwrap_or(-1);
                let pops = if n < 0 { n.unsigned_abs() as usize } else { 1 };
                for _ in 0..pops.min(MAX_SAVED) {
                    if let Some(s) = self.saved.pop() {
                        self.state = s;
                    }
                }
            }
            0x020B => self.state.org = (i(2), i(0)),
            0x020C => self.state.ext = (i(2), i(0)),
            0x020F => self.state.org = (self.state.org.0 + i(2), self.state.org.1 + i(0)),
            0x0410 => {
                let (xn, xd, yn, yd) = (i(2), i(0), i(6), i(4));
                if xd != 0.0 && yd != 0.0 {
                    self.state.ext = (self.state.ext.0 * xn / xd, self.state.ext.1 * yn / yd);
                }
            }
            0x0106 => self.state.even_odd = le16(p, 0) != Some(2),
            0x0102 => self.state.opaque_bk = le16(p, 0) == Some(2),
            0x0201 => {
                if let Some(c) = colorref(p, 0) {
                    self.state.bk = c;
                }
            }
            // Objects.
            0x02FA => {
                if let (Some(style), Some(c)) = (le16(p, 0), colorref(p, 6)) {
                    self.create(Object::Pen(Pen {
                        style: style & 0xF,
                        width: i(2).abs(),
                        color: c,
                    }));
                }
            }
            0x02FC => {
                let brush = match (le16(p, 0), colorref(p, 2)) {
                    (Some(0), Some(c)) => Brush::Solid(c),
                    (Some(2), Some(c)) => Brush::Hatch(le16(p, 6).unwrap_or(0), c),
                    _ => Brush::Null,
                };
                self.create(Object::Brush(brush));
            }
            0x0142 => {
                // DibCreatePatternBrush: style, color usage, then the DIB.
                let brush = p
                    .get(4..)
                    .and_then(dib_pixmap)
                    .map_or(Brush::Solid([128, 128, 128]), Brush::Pattern);
                self.create(Object::Brush(brush));
            }
            0x02FB | 0x00F7 | 0x06FF | 0x01F9 => self.create(Object::Other),
            0x012D => {
                let chosen = le16(p, 0)
                    .and_then(|n| self.objects.get(usize::from(n)))
                    .and_then(Option::as_ref);
                match chosen {
                    Some(Object::Pen(pen)) => self.state.pen = pen.clone(),
                    Some(Object::Brush(b)) => self.state.brush = b.clone(),
                    _ => {}
                }
            }
            0x01F0 => {
                if let Some(slot) = le16(p, 0).and_then(|n| self.objects.get_mut(usize::from(n))) {
                    *slot = None;
                }
            }
            // Drawing.
            0x0214 => self.at = (i(2), i(0)),
            0x0213 => {
                let (from, to) = ((self.at.0, self.at.1), (i(2), i(0)));
                let mut pb = PathBuilder::new();
                let a = self.map(from.0, from.1);
                let b = self.map(to.0, to.1);
                pb.move_to(a.0, a.1);
                pb.line_to(b.0, b.1);
                if let Some(path) = pb.finish() {
                    self.stroke(&path);
                }
                self.at = to;
            }
            0x0324 | 0x0325 => {
                let count = usize::from(le16(p, 0).unwrap_or(0));
                let pts = self.points(p, 2, count);
                let closed = func == 0x0324;
                if let Some(path) = poly_path(&[pts], closed) {
                    if closed {
                        self.fill(&path);
                    }
                    self.stroke(&path);
                }
            }
            0x0538 => {
                let n = usize::from(le16(p, 0).unwrap_or(0));
                let mut at = 2 + n * 2;
                let mut polys = Vec::new();
                for k in 0..n {
                    let count = usize::from(le16(p, 2 + k * 2).unwrap_or(0));
                    polys.push(self.points(p, at, count));
                    at += count * 4;
                }
                if let Some(path) = poly_path(&polys, true) {
                    self.fill(&path);
                    self.stroke(&path);
                }
            }
            0x041B | 0x0418 | 0x061C => {
                // Rectangle and Ellipse: bottom, right, top, left; RoundRect
                // has the corner's height and width in front of them.
                let o = if func == 0x061C { 4 } else { 0 };
                let (b, r, t, l) = (i(o), i(o + 2), i(o + 4), i(o + 6));
                let (a, c) = (self.map(l, t), self.map(r, b));
                let path = match func {
                    0x041B => rect_path(a, c),
                    0x0418 => ellipse_path(a, c),
                    _ => {
                        let u = self.unit();
                        round_rect_path(a, c, i(2).abs() * u / 2.0, i(0).abs() * u / 2.0)
                    }
                };
                if let Some(path) = path {
                    self.fill(&path);
                    self.stroke(&path);
                }
            }
            0x0817 | 0x081A | 0x0830 => {
                // Arc, Pie, Chord: yEnd, xEnd, yStart, xStart, bottom, right, top, left.
                let (b, r, t, l) = (i(8), i(10), i(12), i(14));
                let (cx, cy) = ((l + r) / 2.0, (t + b) / 2.0);
                let (rx, ry) = ((r - l).abs() / 2.0, (b - t).abs() / 2.0);
                if rx > 0.0 && ry > 0.0 {
                    let angle = |x: f32, y: f32| ((y - cy) / ry).atan2((x - cx) / rx);
                    let a0 = angle(i(6), i(4));
                    let a1 = angle(i(2), i(0));
                    // Counter-clockwise on the screen: the angle decreases.
                    let mut sweep = a1 - a0;
                    if sweep >= 0.0 {
                        sweep -= std::f32::consts::TAU;
                    }
                    if (a1 - a0).abs() < 1e-6 {
                        sweep = -std::f32::consts::TAU;
                    }
                    let mut pb = PathBuilder::new();
                    for k in 0..=ARC_STEPS {
                        let a = a0 + sweep * k as f32 / ARC_STEPS as f32;
                        let (x, y) = self.map(cx + rx * a.cos(), cy + ry * a.sin());
                        if k == 0 {
                            pb.move_to(x, y);
                        } else {
                            pb.line_to(x, y);
                        }
                    }
                    if func == 0x081A {
                        let (x, y) = self.map(cx, cy);
                        pb.line_to(x, y);
                    }
                    if func != 0x0817 {
                        pb.close();
                    }
                    if let Some(path) = pb.finish() {
                        if func != 0x0817 {
                            self.fill(&path);
                        }
                        self.stroke(&path);
                    }
                }
            }
            0x0F43 => self.stretch_dib(p, true),
            0x0B41 => self.stretch_dib(p, false),
            0x0940 => self.dib_blt(p),
            0x0521 | 0x0A32 | 0x0A2D => self.text_skipped = true,
            _ => {}
        }
    }

    fn points(&self, p: &[u8], at: usize, count: usize) -> Vec<(f32, f32)> {
        (0..count)
            .map_while(|k| self.point_at(p, at + k * 4))
            .collect()
    }

    fn fill(&mut self, path: &Path) {
        if !sane(path) {
            return;
        }
        let rule = if self.state.even_odd {
            FillRule::EvenOdd
        } else {
            FillRule::Winding
        };
        let mut paint = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        match self.state.brush.clone() {
            Brush::Null => {}
            Brush::Solid([r, g, b]) => {
                paint.set_color_rgba8(r, g, b, 255);
                self.pixmap
                    .fill_path(path, &paint, rule, Transform::identity(), None);
            }
            Brush::Hatch(style, [r, g, b]) => {
                if self.state.opaque_bk {
                    let [br, bg, bb] = self.state.bk;
                    paint.set_color_rgba8(br, bg, bb, 255);
                    self.pixmap
                        .fill_path(path, &paint, rule, Transform::identity(), None);
                }
                let tile = hatch_tile(style, [r, g, b]);
                let paint = Paint {
                    shader: Pattern::new(
                        tile.as_ref(),
                        SpreadMode::Repeat,
                        FilterQuality::Nearest,
                        1.0,
                        Transform::identity(),
                    ),
                    ..Paint::default()
                };
                self.pixmap
                    .fill_path(path, &paint, rule, Transform::identity(), None);
            }
            Brush::Pattern(tile) => {
                let paint = Paint {
                    shader: Pattern::new(
                        tile.as_ref(),
                        SpreadMode::Repeat,
                        FilterQuality::Nearest,
                        1.0,
                        Transform::identity(),
                    ),
                    ..Paint::default()
                };
                self.pixmap
                    .fill_path(path, &paint, rule, Transform::identity(), None);
            }
        }
    }

    fn stroke(&mut self, path: &Path) {
        if !sane(path) {
            return;
        }
        let pen = self.state.pen.clone();
        if pen.style == 5 {
            return;
        }
        let width = (pen.width * self.unit()).max(1.0);
        let mut paint = Paint::default();
        paint.set_color_rgba8(pen.color[0], pen.color[1], pen.color[2], 255);
        paint.anti_alias = true;
        let pattern: &[f32] = match pen.style {
            1 => &[18.0, 6.0],
            2 => &[3.0, 3.0],
            3 => &[9.0, 6.0, 3.0, 6.0],
            4 => &[9.0, 3.0, 3.0, 3.0, 3.0, 3.0],
            _ => &[],
        };
        let stroke = Stroke {
            width,
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            dash: StrokeDash::new(pattern.iter().map(|d| d * width.max(1.0)).collect(), 0.0),
            ..Stroke::default()
        };
        self.pixmap
            .stroke_path(path, &paint, &stroke, Transform::identity(), None);
    }

    /// `StretchDIBits` (a 2-byte colour usage after the 4-byte raster operation)
    /// and `DibStretchBlt`: source then destination rectangle, then the DIB.
    fn stretch_dib(&mut self, p: &[u8], has_usage: bool) {
        let rop = le32(p, 0).unwrap_or(0);
        let rect_at = if has_usage { 6 } else { 4 };
        let get = |o: usize| i16_at(p, rect_at + o).map(f32::from);
        // Source height, width, y, x; destination height, width, y, x.
        let (Some(dh), Some(dw), Some(dy), Some(dx)) = (get(8), get(10), get(12), get(14)) else {
            return;
        };
        if self.bitmaps >= MAX_BITMAPS {
            return;
        }
        self.bitmaps += 1;
        let Some(tile) = p.get(rect_at + 16..).and_then(dib_pixmap) else {
            return;
        };
        self.draw_bitmap(&tile, rop, dx, dy, dw, dh);
    }

    fn dib_blt(&mut self, p: &[u8]) {
        let rop = le32(p, 0).unwrap_or(0);
        let get = |o: usize| i16_at(p, 4 + o).map(f32::from);
        // Source y, x; height, width; destination y, x.
        let (Some(h), Some(w), Some(dy), Some(dx)) = (get(4), get(6), get(8), get(10)) else {
            return;
        };
        if self.bitmaps >= MAX_BITMAPS {
            return;
        }
        self.bitmaps += 1;
        match p.get(16..).and_then(dib_pixmap) {
            Some(tile) => self.draw_bitmap(&tile, rop, dx, dy, w, h),
            None => {
                // No bitmap: a fill with a stock colour.
                let paint_black = rop == 0x0042_0000;
                let paint_white = rop == 0x00FF_0062;
                if paint_black || paint_white {
                    let (a, b) = (self.map(dx, dy), self.map(dx + w, dy + h));
                    if let Some(path) = rect_path(a, b) {
                        let mut paint = Paint::default();
                        let v = if paint_black { 0 } else { 255 };
                        paint.set_color_rgba8(v, v, v, 255);
                        self.pixmap.fill_path(
                            &path,
                            &paint,
                            FillRule::Winding,
                            Transform::identity(),
                            None,
                        );
                    }
                }
            }
        }
    }

    fn draw_bitmap(&mut self, tile: &Pixmap, rop: u32, dx: f32, dy: f32, dw: f32, dh: f32) {
        // A copy, or an inverted copy; the other raster operations combine the
        // bitmap with what is there and are not reproduced.
        if rop != 0x00CC_0020 && rop != 0x0033_0008 {
            return;
        }
        let mut tile = tile.clone();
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
        let (a, b) = (self.map(dx, dy), self.map(dx + dw, dy + dh));
        let (w, h) = (tile.width() as f32, tile.height() as f32);
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        // Source pixels onto the destination rectangle (a negative extent
        // flips it).
        let transform = Transform::from_row((b.0 - a.0) / w, 0.0, 0.0, (b.1 - a.1) / h, a.0, a.1);
        let paint = PixmapPaint {
            quality: FilterQuality::Bilinear,
            ..PixmapPaint::default()
        };
        self.pixmap
            .draw_pixmap(0, 0, tile.as_ref(), &paint, transform, None);
    }
}

/// Whether a path in canvas pixels is of a size a renderer can take: a
/// damaged record can name coordinates in the billions.
pub(super) fn sane(path: &Path) -> bool {
    const LIMIT: f32 = 1.0e6;
    let b = path.bounds();
    b.left() > -LIMIT && b.top() > -LIMIT && b.right() < LIMIT && b.bottom() < LIMIT
}

fn poly_path(polys: &[Vec<(f32, f32)>], closed: bool) -> Option<Path> {
    let mut pb = PathBuilder::new();
    for pts in polys {
        let mut it = pts.iter();
        let first = it.next()?;
        pb.move_to(first.0, first.1);
        for p in it {
            pb.line_to(p.0, p.1);
        }
        if closed {
            pb.close();
        }
    }
    pb.finish()
}

pub(super) fn rect_path(a: (f32, f32), b: (f32, f32)) -> Option<Path> {
    let r = Rect::from_ltrb(a.0.min(b.0), a.1.min(b.1), a.0.max(b.0), a.1.max(b.1))?;
    Some(PathBuilder::from_rect(r))
}

pub(super) fn ellipse_path(a: (f32, f32), b: (f32, f32)) -> Option<Path> {
    let r = Rect::from_ltrb(a.0.min(b.0), a.1.min(b.1), a.0.max(b.0), a.1.max(b.1))?;
    PathBuilder::from_oval(r)
}

pub(super) fn round_rect_path(a: (f32, f32), b: (f32, f32), rx: f32, ry: f32) -> Option<Path> {
    let (l, t, r, bt) = (a.0.min(b.0), a.1.min(b.1), a.0.max(b.0), a.1.max(b.1));
    let rx = rx.min((r - l) / 2.0).max(0.0);
    let ry = ry.min((bt - t) / 2.0).max(0.0);
    // A quarter ellipse as one cubic.
    const K: f32 = 0.552_285;
    let mut pb = PathBuilder::new();
    pb.move_to(l + rx, t);
    pb.line_to(r - rx, t);
    pb.cubic_to(r - rx + rx * K, t, r, t + ry - ry * K, r, t + ry);
    pb.line_to(r, bt - ry);
    pb.cubic_to(r, bt - ry + ry * K, r - rx + rx * K, bt, r - rx, bt);
    pb.line_to(l + rx, bt);
    pb.cubic_to(l + rx - rx * K, bt, l, bt - ry + ry * K, l, bt - ry);
    pb.line_to(l, t + ry);
    pb.cubic_to(l, t + ry - ry * K, l + rx - rx * K, t, l + rx, t);
    pb.close();
    pb.finish()
}

/// A hatch brush's 8 x 8 tile: horizontal, vertical, forward and backward
/// diagonal, cross, diagonal cross.
pub(super) fn hatch_tile(style: u16, [r, g, b]: [u8; 3]) -> Pixmap {
    let mut tile = Pixmap::new(8, 8).expect("8 x 8 is a size");
    let mut paint = Paint::default();
    paint.set_color_rgba8(r, g, b, 255);
    paint.anti_alias = false;
    let line = |tile: &mut Pixmap, from: (f32, f32), to: (f32, f32)| {
        let mut pb = PathBuilder::new();
        pb.move_to(from.0, from.1);
        pb.line_to(to.0, to.1);
        if let Some(path) = pb.finish() {
            let stroke = Stroke {
                width: 1.0,
                ..Stroke::default()
            };
            tile.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
        }
    };
    let horizontal = matches!(style, 0 | 4);
    let vertical = matches!(style, 1 | 4);
    let forward = matches!(style, 2 | 5);
    let backward = matches!(style, 3 | 5);
    if horizontal {
        line(&mut tile, (0.0, 4.5), (8.0, 4.5));
    }
    if vertical {
        line(&mut tile, (4.5, 0.0), (4.5, 8.0));
    }
    if forward {
        line(&mut tile, (0.0, 8.0), (8.0, 0.0));
    }
    if backward {
        line(&mut tile, (0.0, 0.0), (8.0, 8.0));
    }
    tile
}

/// A device-independent bitmap (a `BITMAPINFOHEADER`, its palette and the
/// pixels) as a pixmap, through the BMP decoder.
pub(super) fn dib_pixmap(dib: &[u8]) -> Option<Pixmap> {
    let header = le32(dib, 0)? as usize;
    if !(12..=124).contains(&header) || dib.len() <= header {
        return None;
    }
    let bits = if header == 12 {
        u32::from(le16(dib, 10)?)
    } else {
        u32::from(le16(dib, 14)?)
    };
    // The size a damaged header claims must not size an allocation.
    let (w, h) = if header == 12 {
        (i64::from(le16(dib, 4)?), i64::from(le16(dib, 6)?))
    } else {
        (
            i64::from(le32(dib, 4)? as i32),
            i64::from(le32(dib, 8)? as i32).abs(),
        )
    };
    if w <= 0 || h <= 0 || w.saturating_mul(h) > MAX_BITMAP_PIXELS {
        return None;
    }
    let compression = if header >= 40 { le32(dib, 16)? } else { 0 };
    let used = if header >= 40 { le32(dib, 32)? } else { 0 };
    let palette = if bits <= 8 {
        if used > 0 {
            used.min(256)
        } else {
            1 << bits
        }
    } else {
        used.min(256)
    } as usize;
    let entry = if header == 12 { 3 } else { 4 };
    let masks = if header == 40 && (compression == 3 || compression == 6) {
        if compression == 3 {
            12
        } else {
            16
        }
    } else {
        0
    };
    let offset = 14 + header + masks + palette * entry;
    let mut file = Vec::with_capacity(14 + dib.len());
    file.extend(b"BM");
    file.extend(((14 + dib.len()) as u32).to_le_bytes());
    file.extend([0u8; 4]);
    file.extend((offset as u32).to_le_bytes());
    file.extend(dib);
    let img = ::image::load_from_memory_with_format(&file, ::image::ImageFormat::Bmp)
        .ok()?
        .to_rgba8();
    let (w, h) = img.dimensions();
    let mut pix = Pixmap::new(w, h)?;
    for (dst, src) in pix.pixels_mut().iter_mut().zip(img.pixels()) {
        *dst = resvg::tiny_skia::ColorU8::from_rgba(src[0], src[1], src[2], src[3]).premultiply();
    }
    Some(pix)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn record(func: u16, params: &[i16]) -> Vec<u8> {
        let mut r = ((3 + params.len()) as u32).to_le_bytes().to_vec();
        r.extend(func.to_le_bytes());
        r.extend(params.iter().flat_map(|p| p.to_le_bytes()));
        r
    }

    fn raw_record(func: u16, params: &[u8]) -> Vec<u8> {
        let mut r = (((6 + params.len()) / 2) as u32).to_le_bytes().to_vec();
        r.extend(func.to_le_bytes());
        r.extend(params);
        r
    }

    /// A placeable metafile of a 100 x 100 window: a red square on the left
    /// half, drawn as a polygon with a null pen.
    fn red_square() -> Vec<u8> {
        let mut f = PLACEABLE_KEY.to_le_bytes().to_vec();
        f.extend([0, 0]);
        f.extend([0, 0, 0, 0, 100, 0, 100, 0]); // left, top, right, bottom
        f.extend(96u16.to_le_bytes());
        f.extend([0u8; 6]);
        f.extend([1, 0, 9, 0, 0, 3]); // type, header size, version
        f.extend([0u8; 12]);
        f.extend(record(0x020C, &[100, 100])); // SetWindowExt (y, x)
        f.extend(record(0x020B, &[0, 0]));
        // CreatePenIndirect: null pen.
        f.extend(raw_record(0x02FA, &[5, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        // CreateBrushIndirect: solid red.
        f.extend(raw_record(0x02FC, &[0, 0, 255, 0, 0, 0, 0, 0]));
        f.extend(record(0x012D, &[0])); // SelectObject pen
        f.extend(record(0x012D, &[1])); // SelectObject brush
        f.extend(record(0x0324, &[4, 0, 0, 50, 0, 50, 100, 0, 100])); // Polygon
        f.extend(record(0x0000, &[]));
        f
    }

    #[test]
    fn a_polygon_is_filled_with_the_selected_brush() {
        let mut notes = Vec::new();
        let img = decode(&red_square(), &mut notes).unwrap().to_rgba8();
        assert_eq!(img.dimensions(), (1024, 1024));
        assert_eq!(img.get_pixel(256, 512).0, [255, 0, 0, 255], "inside");
        assert_eq!(img.get_pixel(800, 512).0[3], 0, "outside is transparent");
        assert!(notes.is_empty());
    }

    #[test]
    fn text_is_not_drawn_and_says_so() {
        let mut f = red_square();
        f.truncate(f.len() - 6);
        f.extend(raw_record(0x0521, &[1, 0, b'A', 0, 0, 0, 0, 0]));
        f.extend(record(0x0000, &[]));
        let mut notes = Vec::new();
        decode(&f, &mut notes).unwrap();
        assert!(notes.contains(&ViewerNote::MissingFonts));
    }

    #[test]
    fn a_metafile_is_told_by_its_header() {
        assert!(is_wmf(&red_square()));
        assert!(is_wmf(&[1, 0, 9, 0, 0, 3, 0, 0]));
        assert!(!is_wmf(b"BM\0\0\0\0\0\0"));
        assert!(!is_wmf(&[]));
    }

    #[test]
    fn damaged_metafiles_never_panic() {
        let good = red_square();
        for cut in 0..good.len() {
            let _ = decode(&good[..cut], &mut Vec::new());
        }
        // Every byte of the body, set to extremes.
        for at in 22..good.len() {
            for v in [0u8, 0xFF, 0x7F, 0x80] {
                let mut bad = good.clone();
                bad[at] = v;
                let _ = decode(&bad, &mut Vec::new());
            }
        }
    }

    /// `FORENSICS_WMF_DIR`: every `.wmf` of the folder draws; `FORENSICS_WMF_OUT`
    /// gets contact sheets (16 pictures on white, 256 px each) to look at.
    #[test]
    #[ignore]
    fn real_metafiles_draw() {
        let Ok(dir) = std::env::var("FORENSICS_WMF_DIR") else {
            return;
        };
        let out = std::env::var("FORENSICS_WMF_OUT").ok();
        let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().collect();
        files.sort_by_key(|e| e.file_name());
        let mut stats: HashMap<&str, usize> = HashMap::new();
        let mut sheet = ::image::RgbaImage::from_pixel(1024, 1024, ::image::Rgba([255; 4]));
        let mut n = 0;
        for e in files {
            let name = e.file_name().to_string_lossy().into_owned();
            let bytes = std::fs::read(e.path()).unwrap();
            let started = std::time::Instant::now();
            let mut notes = Vec::new();
            match decode(&bytes, &mut notes) {
                Ok(img) => {
                    *stats.entry("ok").or_default() += 1;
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
                    *stats.entry("failed").or_default() += 1;
                    println!("{name}: {e}");
                }
            }
        }
        if n % 16 != 0 {
            if let Some(o) = &out {
                sheet.save(format!("{o}/sheet_{}.png", n / 16 + 1)).unwrap();
            }
        }
        println!("{stats:?}");
    }

    /// `FORENSICS_WMF_DIR`: real files with random bytes overwritten and cuts
    /// never panic nor run away.
    #[test]
    #[ignore]
    fn real_metafiles_survive_damage() {
        let Ok(dir) = std::env::var("FORENSICS_WMF_DIR") else {
            return;
        };
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let started = std::time::Instant::now();
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let good = std::fs::read(e.path()).unwrap();
            for round in 0..20 {
                let mut bad = good.clone();
                for _ in 0..(1 + next() % 40) {
                    let at = (next() as usize) % bad.len();
                    bad[at] = next() as u8;
                }
                if round % 5 == 0 {
                    bad.truncate((next() as usize) % bad.len());
                }
                let _ = decode(&bad, &mut Vec::new());
            }
        }
        println!("damaged: {:?}", started.elapsed());
    }
}
