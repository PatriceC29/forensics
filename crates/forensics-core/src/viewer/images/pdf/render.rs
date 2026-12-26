//! The content stream interpreter (ISO 32000-1 §8-9, §11): graphics state,
//! paths, painting, clipping, colors, shadings and patterns, images, form
//! XObjects, transparency (constant alpha, blend modes, soft masks,
//! groups), optional content, text -- drawn with `tiny-skia`.

use std::collections::HashMap;
use std::rc::Rc;

use resvg::tiny_skia::{
    BlendMode, FillRule, FilterQuality, LineCap, LineJoin, Mask, MaskType, Paint, Path,
    PathBuilder, Pattern, Pixmap, PixmapPaint, Rect, SpreadMode, Stroke, StrokeDash, Transform,
};

use super::color::ColorSpace;
use super::document::Doc;
use super::filters;
use super::font::Font;
use super::image;
use super::object::{Dict, Lexer, Obj, Token};
use super::shading::Shading;

/// Form XObjects, patterns and Type 3 glyphs nested at most.
const MAX_DEPTH: usize = 24;
/// Operators executed at most (a crafted file can't loop forever).
const MAX_OPS: usize = 20_000_000;
/// Operands kept at most.
const MAX_OPERANDS: usize = 64;

#[derive(Clone)]
pub(super) struct Ink {
    space: Rc<ColorSpace>,
    comps: Vec<f32>,
    pattern: Option<Obj>,
}

impl Ink {
    fn new(space: ColorSpace) -> Ink {
        let comps = space.initial();
        Ink {
            space: Rc::new(space),
            comps,
            pattern: None,
        }
    }
    fn rgb(&self) -> [f32; 3] {
        self.space.rgb(&self.comps)
    }
}

#[derive(Clone)]
struct GState {
    ctm: Transform,
    clip: Option<Rc<Mask>>,
    fill: Ink,
    stroke: Ink,
    line_width: f32,
    cap: LineCap,
    join: LineJoin,
    miter: f32,
    dash: Option<(Vec<f32>, f32)>,
    fill_alpha: f32,
    stroke_alpha: f32,
    blend: BlendMode,
    smask: Option<Rc<Mask>>,
    font: Option<Rc<Font>>,
    font_size: f32,
    char_spacing: f32,
    word_spacing: f32,
    h_scale: f32,
    leading: f32,
    rise: f32,
    render_mode: u8,
}

impl GState {
    fn new(ctm: Transform) -> GState {
        GState {
            ctm,
            clip: None,
            fill: Ink::new(ColorSpace::Gray),
            stroke: Ink::new(ColorSpace::Gray),
            line_width: 1.0,
            cap: LineCap::Butt,
            join: LineJoin::Miter,
            miter: 10.0,
            dash: None,
            fill_alpha: 1.0,
            stroke_alpha: 1.0,
            blend: BlendMode::SourceOver,
            smask: None,
            font: None,
            font_size: 0.0,
            char_spacing: 0.0,
            word_spacing: 0.0,
            h_scale: 1.0,
            leading: 0.0,
            rise: 0.0,
            render_mode: 0,
        }
    }
}

pub(super) struct Renderer<'d, 'a> {
    doc: &'d Doc<'a>,
    pub pixmap: Pixmap,
    gs: GState,
    stack: Vec<GState>,
    path: PathBuilder,
    pending_clip: Option<FillRule>,
    tm: Transform,
    tlm: Transform,
    text_clip: Option<PathBuilder>,
    fonts: HashMap<usize, Rc<Font>>,
    /// Optional content: hidden groups (by object number), and the marked
    /// content nesting, `true` where hidden.
    hidden_ocgs: Rc<Vec<u32>>,
    marked: Vec<bool>,
    ops: usize,
    pub partial: bool,
    pub missing_fonts: bool,
    /// Text in fonts the file doesn't embed was drawn with stand-ins.
    pub substituted_fonts: bool,
    /// Reading the text, not drawing: nothing is painted, images are not
    /// decoded, the characters are collected in `text`.
    text_only: bool,
    pub text: String,
    /// Where the last character collected ended (device space).
    text_end: Option<(f32, f32)>,
}

fn floats(o: &Obj) -> Vec<f32> {
    o.as_array()
        .map(|a| a.iter().map(|x| x.as_f32().unwrap_or(0.0)).collect())
        .unwrap_or_default()
}

fn matrix(v: &[f32]) -> Option<Transform> {
    (v.len() == 6).then(|| Transform::from_row(v[0], v[1], v[2], v[3], v[4], v[5]))
}

fn blend(name: &[u8]) -> BlendMode {
    match name {
        b"Multiply" => BlendMode::Multiply,
        b"Screen" => BlendMode::Screen,
        b"Overlay" => BlendMode::Overlay,
        b"Darken" => BlendMode::Darken,
        b"Lighten" => BlendMode::Lighten,
        b"ColorDodge" => BlendMode::ColorDodge,
        b"ColorBurn" => BlendMode::ColorBurn,
        b"HardLight" => BlendMode::HardLight,
        b"SoftLight" => BlendMode::SoftLight,
        b"Difference" => BlendMode::Difference,
        b"Exclusion" => BlendMode::Exclusion,
        b"Hue" => BlendMode::Hue,
        b"Saturation" => BlendMode::Saturation,
        b"Color" => BlendMode::Color,
        b"Luminosity" => BlendMode::Luminosity,
        _ => BlendMode::SourceOver,
    }
}

impl<'d, 'a> Renderer<'d, 'a> {
    pub fn new(doc: &'d Doc<'a>, pixmap: Pixmap, ctm: Transform, hidden_ocgs: Vec<u32>) -> Self {
        Renderer {
            doc,
            pixmap,
            gs: GState::new(ctm),
            stack: Vec::new(),
            path: PathBuilder::new(),
            pending_clip: None,
            tm: Transform::identity(),
            tlm: Transform::identity(),
            text_clip: None,
            fonts: HashMap::new(),
            hidden_ocgs: Rc::new(hidden_ocgs),
            marked: Vec::new(),
            ops: 0,
            partial: false,
            missing_fonts: false,
            substituted_fonts: false,
            text_only: false,
            text: String::new(),
            text_end: None,
        }
    }

    /// A reader of the text of the pages, which draws nothing.
    pub fn for_text(doc: &'d Doc<'a>, hidden_ocgs: Vec<u32>) -> Option<Self> {
        let mut r = Renderer::new(doc, Pixmap::new(1, 1)?, Transform::identity(), hidden_ocgs);
        r.text_only = true;
        Some(r)
    }

    /// Starts a page: its text is its own, not the last page's continued.
    pub fn new_page(&mut self) {
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
        self.text_end = None;
        self.gs = GState::new(Transform::identity());
        self.stack.clear();
        self.marked.clear();
        self.tm = Transform::identity();
        self.tlm = Transform::identity();
    }

    fn hidden(&self) -> bool {
        self.marked.iter().any(|&h| h)
    }

    /// The mask to paint through: the clip and the soft mask together.
    fn mask(&self) -> Option<Rc<Mask>> {
        match (&self.gs.clip, &self.gs.smask) {
            (None, None) => None,
            (Some(c), None) => Some(c.clone()),
            (None, Some(s)) => Some(s.clone()),
            (Some(c), Some(s)) => {
                let mut m = (**c).clone();
                for (a, b) in m.data_mut().iter_mut().zip(s.data()) {
                    *a = ((u16::from(*a) * u16::from(*b)) / 255) as u8;
                }
                Some(Rc::new(m))
            }
        }
    }

    fn paint(&self, rgb: [f32; 3], alpha: f32) -> Paint<'static> {
        let mut p = Paint::default();
        p.set_color_rgba8(to8(rgb[0]), to8(rgb[1]), to8(rgb[2]), to8(alpha));
        p.anti_alias = true;
        p.blend_mode = self.gs.blend;
        p
    }

    /// Runs a content stream with `resources`.
    pub fn run(&mut self, content: &[u8], resources: &Dict, depth: usize) {
        if depth > MAX_DEPTH {
            self.partial = true;
            return;
        }
        let mut lx = Lexer::new(content, 0);
        let mut operands: Vec<Obj> = Vec::new();
        let base = self.stack.len();
        while let Some(t) = lx.next() {
            match t {
                Token::Word(op) => {
                    self.ops += 1;
                    if self.ops > MAX_OPS {
                        self.partial = true;
                        return;
                    }
                    if op == b"BI" {
                        self.inline_image(&mut lx, resources);
                    } else {
                        self.op(op, &operands, resources, depth);
                    }
                    operands.clear();
                }
                t => {
                    if let Some(o) = lx.compound(t, 0) {
                        if operands.len() < MAX_OPERANDS {
                            operands.push(o);
                        }
                    }
                }
            }
        }
        // Unbalanced `q`s don't leak out of a stream.
        while self.stack.len() > base {
            if let Some(g) = self.stack.pop() {
                self.gs = g;
            }
        }
    }

    fn op(&mut self, op: &[u8], a: &[Obj], res: &Dict, depth: usize) {
        let f = |i: usize| a.get(i).and_then(Obj::as_f32).unwrap_or(0.0);
        let n = a.len();
        // The last `k` operands as numbers.
        let nums = |k: usize| -> Vec<f32> {
            a[n.saturating_sub(k)..]
                .iter()
                .map(|o| o.as_f32().unwrap_or(0.0))
                .collect()
        };
        match op {
            // Graphics state.
            b"q" => {
                if self.stack.len() < 256 {
                    self.stack.push(self.gs.clone());
                }
            }
            b"Q" => {
                if let Some(g) = self.stack.pop() {
                    self.gs = g;
                }
            }
            b"cm" if n >= 6 => {
                let m = nums(6);
                if let Some(m) = matrix(&m) {
                    self.gs.ctm = self.gs.ctm.pre_concat(m);
                }
            }
            b"w" => self.gs.line_width = f(0).abs(),
            b"J" => {
                self.gs.cap = match f(0) as i32 {
                    1 => LineCap::Round,
                    2 => LineCap::Square,
                    _ => LineCap::Butt,
                }
            }
            b"j" => {
                self.gs.join = match f(0) as i32 {
                    1 => LineJoin::Round,
                    2 => LineJoin::Bevel,
                    _ => LineJoin::Miter,
                }
            }
            b"M" => self.gs.miter = f(0).max(1.0),
            b"d" => {
                let arr = a.first().map(floats).unwrap_or_default();
                self.gs.dash = (!arr.is_empty()
                    && arr.iter().any(|&v| v > 0.0)
                    && arr.iter().all(|&v| v >= 0.0))
                .then(|| (arr, f(1)));
            }
            b"gs" => {
                if let Some(name) = a.first().and_then(Obj::as_name) {
                    self.ext_gstate(name, res, depth);
                }
            }
            // Path construction.
            b"m" if n >= 2 => self.path.move_to(f(0), f(1)),
            b"l" if n >= 2 => self.line_to(f(0), f(1)),
            b"c" if n >= 6 => {
                self.ensure_start(f(0), f(1));
                self.path.cubic_to(f(0), f(1), f(2), f(3), f(4), f(5))
            }
            b"v" if n >= 4 => {
                let cur = self.path.last_point().unwrap_or_default();
                self.ensure_start(cur.x, cur.y);
                self.path.cubic_to(cur.x, cur.y, f(0), f(1), f(2), f(3))
            }
            b"y" if n >= 4 => {
                self.ensure_start(f(0), f(1));
                self.path.cubic_to(f(0), f(1), f(2), f(3), f(2), f(3))
            }
            b"h" => self.path.close(),
            b"re" if n >= 4 => {
                let (x, y, w, h) = (f(0), f(1), f(2), f(3));
                self.path.move_to(x, y);
                self.path.line_to(x + w, y);
                self.path.line_to(x + w, y + h);
                self.path.line_to(x, y + h);
                self.path.close();
            }
            // Painting.
            b"S" => self.finish_path(false, true, FillRule::Winding, false, depth),
            b"s" => self.finish_path(false, true, FillRule::Winding, true, depth),
            b"f" | b"F" => self.finish_path(true, false, FillRule::Winding, false, depth),
            b"f*" => self.finish_path(true, false, FillRule::EvenOdd, false, depth),
            b"B" => self.finish_path(true, true, FillRule::Winding, false, depth),
            b"B*" => self.finish_path(true, true, FillRule::EvenOdd, false, depth),
            b"b" => self.finish_path(true, true, FillRule::Winding, true, depth),
            b"b*" => self.finish_path(true, true, FillRule::EvenOdd, true, depth),
            b"n" => self.finish_path(false, false, FillRule::Winding, false, depth),
            b"W" => self.pending_clip = Some(FillRule::Winding),
            b"W*" => self.pending_clip = Some(FillRule::EvenOdd),
            // Color.
            b"CS" | b"cs" => {
                let space = a
                    .first()
                    .and_then(|o| ColorSpace::parse(self.doc, o, res))
                    .unwrap_or(ColorSpace::Gray);
                let ink = Ink::new(space);
                if op == b"CS" {
                    self.gs.stroke = ink;
                } else {
                    self.gs.fill = ink;
                }
            }
            b"SC" | b"SCN" | b"sc" | b"scn" => {
                let ink = if op[0] == b'S' {
                    &mut self.gs.stroke
                } else {
                    &mut self.gs.fill
                };
                let comps: Vec<f32> = a.iter().filter_map(Obj::as_f32).collect();
                if let Some(name) = a.last().and_then(Obj::as_name) {
                    ink.pattern = self
                        .doc
                        .dict_in(res, b"Pattern")
                        .and_then(|p| p.get(name).map(|o| self.doc.resolve(o)));
                } else {
                    ink.pattern = None;
                }
                if !comps.is_empty() {
                    ink.comps = comps;
                }
            }
            b"G" | b"g" => self.set_ink(op == b"G", ColorSpace::Gray, nums(1)),
            b"RG" | b"rg" => self.set_ink(op == b"RG", ColorSpace::Rgb, nums(3)),
            b"K" | b"k" => self.set_ink(op == b"K", ColorSpace::Cmyk, nums(4)),
            b"sh" => {
                if let Some(name) = a.first().and_then(Obj::as_name) {
                    if let Some(sh) = self
                        .doc
                        .dict_in(res, b"Shading")
                        .and_then(|d| d.get(name).cloned())
                    {
                        if !self.hidden() && !self.text_only {
                            self.shading(&sh, res, None, self.gs.ctm, self.gs.fill_alpha);
                        }
                    }
                }
            }
            // XObjects.
            b"Do" => {
                if let Some(name) = a.first().and_then(Obj::as_name) {
                    if let Some(x) = self
                        .doc
                        .dict_in(res, b"XObject")
                        .and_then(|d| d.get(name).cloned())
                    {
                        self.xobject(&x, depth);
                    }
                }
            }
            // Marked content: optional content may hide what's inside.
            b"BMC" => self.marked.push(false),
            b"BDC" => {
                let hidden = self.oc_hidden(a, res);
                self.marked.push(hidden);
            }
            b"EMC" => {
                self.marked.pop();
            }
            // Text.
            b"BT" => {
                self.tm = Transform::identity();
                self.tlm = Transform::identity();
            }
            b"ET" => {
                if let Some(pb) = self.text_clip.take() {
                    self.apply_clip(pb.finish(), FillRule::Winding, Transform::identity());
                }
            }
            b"Tc" => self.gs.char_spacing = f(0),
            b"Tw" => self.gs.word_spacing = f(0),
            b"Tz" => self.gs.h_scale = f(0) / 100.0,
            b"TL" => self.gs.leading = f(0),
            b"Ts" => self.gs.rise = f(0),
            b"Tr" => self.gs.render_mode = (f(0) as i32).clamp(0, 7) as u8,
            b"Tf" if n >= 2 => {
                self.gs.font_size = f(1);
                self.gs.font = a
                    .first()
                    .and_then(Obj::as_name)
                    .and_then(|name| self.font(name, res));
            }
            b"Td" if n >= 2 => self.next_line(f(0), f(1)),
            b"TD" if n >= 2 => {
                self.gs.leading = -f(1);
                self.next_line(f(0), f(1));
            }
            b"Tm" if n >= 6 => {
                if let Some(m) = matrix(&nums(6)) {
                    self.tm = m;
                    self.tlm = m;
                }
            }
            b"T*" => self.next_line(0.0, -self.gs.leading),
            b"Tj" => {
                if let Some(s) = a.first().and_then(Obj::as_str) {
                    self.show(s, res, depth);
                }
            }
            b"'" => {
                self.next_line(0.0, -self.gs.leading);
                if let Some(s) = a.first().and_then(Obj::as_str) {
                    self.show(s, res, depth);
                }
            }
            b"\"" if n >= 3 => {
                self.gs.word_spacing = f(0);
                self.gs.char_spacing = f(1);
                self.next_line(0.0, -self.gs.leading);
                if let Some(s) = a[2].as_str() {
                    self.show(s, res, depth);
                }
            }
            b"TJ" => {
                for item in a.first().and_then(Obj::as_array).unwrap_or_default() {
                    match item {
                        Obj::Str(s) => self.show(s, res, depth),
                        o => {
                            let adj = o.as_f32().unwrap_or(0.0);
                            let vertical = self.gs.font.as_ref().is_some_and(|f| f.vertical);
                            let d = -adj / 1000.0 * self.gs.font_size;
                            self.tm = if vertical {
                                self.tm.pre_translate(0.0, d)
                            } else {
                                self.tm.pre_translate(d * self.gs.h_scale, 0.0)
                            };
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn set_ink(&mut self, stroke: bool, space: ColorSpace, comps: Vec<f32>) {
        let ink = Ink {
            space: Rc::new(space),
            comps,
            pattern: None,
        };
        if stroke {
            self.gs.stroke = ink;
        } else {
            self.gs.fill = ink;
        }
    }

    fn line_to(&mut self, x: f32, y: f32) {
        if self.path.last_point().is_none() {
            self.path.move_to(x, y);
        } else {
            self.path.line_to(x, y);
        }
    }

    fn ensure_start(&mut self, x: f32, y: f32) {
        if self.path.last_point().is_none() {
            self.path.move_to(x, y);
        }
    }

    fn next_line(&mut self, tx: f32, ty: f32) {
        self.tlm = self.tlm.pre_translate(tx, ty);
        self.tm = self.tlm;
    }

    fn finish_path(&mut self, fill: bool, stroke: bool, rule: FillRule, close: bool, depth: usize) {
        if self.text_only {
            self.path = PathBuilder::new();
            self.pending_clip = None;
            return;
        }
        if close {
            self.path.close();
        }
        let pb = std::mem::replace(&mut self.path, PathBuilder::new());
        let path = pb.finish();
        if let Some(path) = &path {
            if !self.hidden() {
                if fill {
                    self.fill_path(path, rule, self.gs.ctm, depth);
                }
                if stroke {
                    self.stroke_path(path, self.gs.ctm, depth);
                }
            }
        }
        if let Some(clip_rule) = self.pending_clip.take() {
            match path {
                Some(p) => self.apply_clip(Some(p), clip_rule, self.gs.ctm),
                // An empty clip path: nothing shows.
                None => self.apply_clip(None, clip_rule, self.gs.ctm),
            }
        }
    }

    fn apply_clip(&mut self, path: Option<Path>, rule: FillRule, ctm: Transform) {
        let (w, h) = (self.pixmap.width(), self.pixmap.height());
        let mut mask = match &self.gs.clip {
            Some(m) => (**m).clone(),
            None => {
                let Some(mut m) = Mask::new(w, h) else { return };
                if let Some(p) = path.as_ref().filter(|p| !super::super::covers_nothing(p)) {
                    m.fill_path(p, rule, true, ctm);
                }
                self.gs.clip = Some(Rc::new(m));
                return;
            }
        };
        match &path {
            Some(p) if !super::super::covers_nothing(p) => mask.intersect_path(p, rule, true, ctm),
            _ => mask.clear(),
        }
        self.gs.clip = Some(Rc::new(mask));
    }

    fn fill_path(&mut self, path: &Path, rule: FillRule, ctm: Transform, depth: usize) {
        if self.gs.fill.space.paints_nothing() {
            return;
        }
        let alpha = self.gs.fill_alpha;
        match self.gs.fill.pattern.clone() {
            None => {
                let paint = self.paint(self.gs.fill.rgb(), alpha);
                let mask = self.mask();
                self.pixmap
                    .fill_path(path, &paint, rule, ctm, mask.as_deref());
            }
            Some(pat) => {
                let under = self.gs.fill.rgb();
                self.pattern_fill(&pat, path, rule, ctm, alpha, under, depth);
            }
        }
    }

    fn stroke_path(&mut self, path: &Path, ctm: Transform, depth: usize) {
        if self.gs.stroke.space.paints_nothing() {
            return;
        }
        let mut stroke = Stroke {
            width: self.gs.line_width,
            line_cap: self.gs.cap,
            line_join: self.gs.join,
            miter_limit: self.gs.miter,
            dash: None,
        };
        if let Some((arr, phase)) = &self.gs.dash {
            let mut arr = arr.clone();
            if arr.len() % 2 == 1 {
                arr.extend_from_within(..);
            }
            stroke.dash = StrokeDash::new(arr, *phase);
        }
        // A zero width is the thinnest line the device shows: one pixel.
        if stroke.width == 0.0 {
            let scale = ctm.get_scale();
            stroke.width = 1.0 / scale.0.max(scale.1).max(1e-6);
        }
        let alpha = self.gs.stroke_alpha;
        match self.gs.stroke.pattern.clone() {
            None => {
                let paint = self.paint(self.gs.stroke.rgb(), alpha);
                let mask = self.mask();
                self.pixmap
                    .stroke_path(path, &paint, &stroke, ctm, mask.as_deref());
            }
            Some(pat) => {
                // The stroke's outline, filled with the pattern.
                let res_scale = PathStroker::compute_resolution_scale(&ctm);
                if let Some(outline) = path.stroke(&stroke, res_scale) {
                    let under = self.gs.stroke.rgb();
                    self.pattern_fill(&pat, &outline, FillRule::Winding, ctm, alpha, under, depth);
                }
            }
        }
    }

    /// Fills `path` with pattern `pat` (a tiling pattern's cells, or a
    /// shading).
    #[allow(clippy::too_many_arguments)]
    fn pattern_fill(
        &mut self,
        pat: &Obj,
        path: &Path,
        rule: FillRule,
        ctm: Transform,
        alpha: f32,
        under: [f32; 3],
        depth: usize,
    ) {
        let Some(d) = pat.as_dict().cloned() else {
            return;
        };
        let m = matrix(&floats(&self.doc.get_in(&d, b"Matrix"))).unwrap_or_default();
        // A pattern's space is the default (page) space, not the CTM's.
        let base = self.base_ctm();
        let pspace = base.pre_concat(m);
        match self.doc.get_in(&d, b"PatternType").as_int() {
            Some(2) => {
                let sh = self.doc.get_in(&d, b"Shading");
                // Painted through the path, as a clip.
                if super::super::covers_nothing(path) {
                    return;
                }
                let (w, h) = (self.pixmap.width(), self.pixmap.height());
                let Some(mut mask) = Mask::new(w, h) else {
                    return;
                };
                mask.fill_path(path, rule, true, ctm);
                if let Some(c) = self.mask() {
                    for (a, b) in mask.data_mut().iter_mut().zip(c.data()) {
                        *a = ((u16::from(*a) * u16::from(*b)) / 255) as u8;
                    }
                }
                let bounds = path.bounds().transform(ctm).map(|r| {
                    [
                        r.left().floor() as i32,
                        r.top().floor() as i32,
                        r.right().ceil() as i32 + 1,
                        r.bottom().ceil() as i32 + 1,
                    ]
                });
                self.shading(&sh, &Dict::default(), Some((mask, bounds)), pspace, alpha);
            }
            Some(1) => {
                let Obj::Stream(s) = pat else { return };
                let bbox = floats(&self.doc.get_in(&d, b"BBox"));
                let (xs, ys) = (
                    self.doc.get_in(&d, b"XStep").as_f32().unwrap_or(0.0),
                    self.doc.get_in(&d, b"YStep").as_f32().unwrap_or(0.0),
                );
                if bbox.len() < 4 || xs == 0.0 || ys == 0.0 {
                    return;
                }
                let uncolored = self.doc.get_in(&d, b"PaintType").as_int() == Some(2);
                let resources = self.doc.dict_in(&d, b"Resources").unwrap_or_default();
                // The cell rendered at device resolution.
                let (sx, sy) = pspace.get_scale();
                let (cw, ch) = (
                    (xs.abs() * sx).ceil().clamp(1.0, 2048.0) as u32,
                    (ys.abs() * sy).ceil().clamp(1.0, 2048.0) as u32,
                );
                let Some(cell) = Pixmap::new(cw, ch) else {
                    return;
                };
                let cell_ctm = Transform::from_row(
                    cw as f32 / xs,
                    0.0,
                    0.0,
                    -(ch as f32) / ys,
                    -bbox[0] * cw as f32 / xs,
                    ch as f32 + bbox[1] * ch as f32 / ys,
                );
                let (content, cut) = filters::decode(self.doc, s).unwrap_or_default();
                let mut sub = Renderer::new(self.doc, cell, cell_ctm, (*self.hidden_ocgs).clone());
                sub.fonts = self.fonts.clone();
                sub.ops = self.ops;
                if uncolored {
                    sub.gs.fill = Ink {
                        space: Rc::new(ColorSpace::Rgb),
                        comps: under.to_vec(),
                        pattern: None,
                    };
                    sub.gs.stroke = sub.gs.fill.clone();
                }
                sub.run(&content, &resources, depth + 1);
                self.ops = sub.ops;
                self.partial |= cut || sub.partial;
                // Tiled through a pattern shader: pattern space to device.
                let shader_ts = pspace.pre_concat(Transform::from_row(
                    xs / cw as f32,
                    0.0,
                    0.0,
                    -ys / ch as f32,
                    bbox[0],
                    bbox[1] + ys,
                ));
                let mut paint = Paint {
                    shader: Pattern::new(
                        sub.pixmap.as_ref(),
                        SpreadMode::Repeat,
                        FilterQuality::Bilinear,
                        alpha,
                        shader_ts,
                    ),
                    anti_alias: true,
                    blend_mode: self.gs.blend,
                    ..Paint::default()
                };
                paint.anti_alias = true;
                let mask = self.mask();
                self.pixmap
                    .fill_path(path, &paint, rule, ctm, mask.as_deref());
            }
            _ => {}
        }
    }

    /// The transform of the page's default space (the CTM at the start).
    fn base_ctm(&self) -> Transform {
        self.stack.first().map_or(self.gs.ctm, |g| g.ctm)
    }

    /// Paints a shading through the clip (or `clip`: a mask and its device
    /// bounds), its space mapped by `ctm`.
    fn shading(
        &mut self,
        sh: &Obj,
        res: &Dict,
        clip: Option<(Mask, Option<[i32; 4]>)>,
        ctm: Transform,
        alpha: f32,
    ) {
        let Some(shading) = Shading::parse(self.doc, sh, res) else {
            return;
        };
        let (w, h) = (self.pixmap.width(), self.pixmap.height());
        let (mask, bounds) = match clip {
            Some((m, b)) => (Some(Rc::new(m)), b),
            None => (self.mask(), None),
        };
        let bbox = bounds.unwrap_or([0, 0, w as i32, h as i32]);
        let Some(mut layer) = Pixmap::new(w, h) else {
            return;
        };
        shading.paint(&mut layer, ctm, bbox, 1.0);
        let paint = PixmapPaint {
            opacity: alpha,
            blend_mode: self.gs.blend,
            quality: FilterQuality::Nearest,
        };
        self.pixmap.draw_pixmap(
            0,
            0,
            layer.as_ref(),
            &paint,
            Transform::identity(),
            mask.as_deref(),
        );
    }

    fn ext_gstate(&mut self, name: &[u8], res: &Dict, depth: usize) {
        let Some(gs) = self
            .doc
            .dict_in(res, b"ExtGState")
            .and_then(|d| d.get(name).map(|o| self.doc.resolve(o)))
        else {
            return;
        };
        let Some(d) = gs.as_dict() else { return };
        for (k, v) in &d.0 {
            let v = self.doc.resolve(v);
            match &k[..] {
                b"LW" => self.gs.line_width = v.as_f32().unwrap_or(1.0).abs(),
                b"LC" => self.op(b"J", &[v], res, depth),
                b"LJ" => self.op(b"j", &[v], res, depth),
                b"ML" => self.gs.miter = v.as_f32().unwrap_or(10.0).max(1.0),
                b"D" => {
                    if let Some(arr) = v.as_array() {
                        let ops: Vec<Obj> = arr.to_vec();
                        self.op(b"d", &ops, res, depth);
                    }
                }
                b"CA" => self.gs.stroke_alpha = v.as_f32().unwrap_or(1.0).clamp(0.0, 1.0),
                b"ca" => self.gs.fill_alpha = v.as_f32().unwrap_or(1.0).clamp(0.0, 1.0),
                b"BM" => {
                    let n = match &v {
                        Obj::Array(a) => a.first().and_then(Obj::as_name).map(<[u8]>::to_vec),
                        o => o.as_name().map(<[u8]>::to_vec),
                    };
                    self.gs.blend = n.map_or(BlendMode::SourceOver, |n| blend(&n));
                }
                b"SMask" => {
                    self.gs.smask = match &v {
                        Obj::Dict(m) => self.soft_mask(m, depth),
                        _ => None,
                    };
                }
                b"Font" => {
                    if let Some(arr) = v.as_array() {
                        if let (Some(Obj::Ref(r, _)), Some(size)) =
                            (arr.first(), arr.get(1).and_then(Obj::as_f32))
                        {
                            self.gs.font = self.load_font((*r as usize) << 1, &self.doc.get(*r));
                            self.gs.font_size = size;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// A soft mask: its group rendered, then luminosity or alpha.
    fn soft_mask(&mut self, m: &Dict, depth: usize) -> Option<Rc<Mask>> {
        let Obj::Stream(g) = self.doc.get_in(m, b"G") else {
            return None;
        };
        let luminosity = self.doc.get_in(m, b"S").as_name() != Some(b"Alpha");
        let (w, h) = (self.pixmap.width(), self.pixmap.height());
        let mut layer = Pixmap::new(w, h)?;
        if luminosity {
            // The backdrop: black unless /BC says otherwise.
            let bc = floats(&self.doc.get_in(m, b"BC"));
            let gray = if bc.is_empty() {
                0.0
            } else {
                bc.iter().sum::<f32>() / bc.len() as f32
            };
            layer.fill(
                resvg::tiny_skia::Color::from_rgba(gray, gray, gray, 1.0)
                    .unwrap_or(resvg::tiny_skia::Color::BLACK),
            );
        }
        let saved = std::mem::replace(&mut self.pixmap, layer);
        let saved_gs = self.gs.clone();
        self.gs.smask = None;
        self.gs.clip = None;
        self.gs.fill_alpha = 1.0;
        self.gs.stroke_alpha = 1.0;
        self.gs.blend = BlendMode::SourceOver;
        self.form(&g, depth);
        self.gs = saved_gs;
        let layer = std::mem::replace(&mut self.pixmap, saved);
        Some(Rc::new(Mask::from_pixmap(
            layer.as_ref(),
            if luminosity {
                MaskType::Luminance
            } else {
                MaskType::Alpha
            },
        )))
    }

    fn xobject(&mut self, x: &Obj, depth: usize) {
        if self.hidden() {
            return;
        }
        let x = self.doc.resolve(x);
        let Obj::Stream(s) = &x else { return };
        if self.oc_dict_hidden(&s.dict) {
            return;
        }
        match self.doc.get_in(&s.dict, b"Subtype").as_name() {
            Some(b"Image") => {
                let fill = self.gs.fill.rgb();
                let res = Dict::default();
                self.draw_image(
                    &s.dict,
                    &s.raw,
                    &res,
                    [fill[0], fill[1], fill[2], self.gs.fill_alpha],
                );
            }
            Some(b"Form") => {
                let group = self
                    .doc
                    .dict_in(&s.dict, b"Group")
                    .is_some_and(|g| self.doc.get_in(&g, b"S").as_name() == Some(b"Transparency"));
                if group
                    && (self.gs.fill_alpha < 1.0
                        || self.gs.blend != BlendMode::SourceOver
                        || self.gs.smask.is_some())
                {
                    // Rendered on its own, then composited as one.
                    let (w, h) = (self.pixmap.width(), self.pixmap.height());
                    let Some(layer) = Pixmap::new(w, h) else {
                        return;
                    };
                    let saved = std::mem::replace(&mut self.pixmap, layer);
                    let saved_gs = self.gs.clone();
                    let mask = self.mask();
                    self.gs.fill_alpha = 1.0;
                    self.gs.stroke_alpha = 1.0;
                    self.gs.blend = BlendMode::SourceOver;
                    self.gs.smask = None;
                    self.gs.clip = None;
                    self.form(s, depth);
                    self.gs = saved_gs;
                    let layer = std::mem::replace(&mut self.pixmap, saved);
                    let paint = PixmapPaint {
                        opacity: self.gs.fill_alpha,
                        blend_mode: self.gs.blend,
                        quality: FilterQuality::Nearest,
                    };
                    self.pixmap.draw_pixmap(
                        0,
                        0,
                        layer.as_ref(),
                        &paint,
                        Transform::identity(),
                        mask.as_deref(),
                    );
                } else {
                    self.form(s, depth);
                }
            }
            _ => {}
        }
    }

    /// An annotation's appearance stream fitted into its rectangle (ISO
    /// 32000-1 §12.5.5): the box transformed by the form's matrix is
    /// mapped onto `rect`.
    pub fn annotation(&mut self, s: &super::object::Stream, rect: [f32; 4]) {
        let d = &s.dict;
        let bbox = floats(&self.doc.get_in(d, b"BBox"));
        if bbox.len() != 4 {
            return;
        }
        let m = matrix(&floats(&self.doc.get_in(d, b"Matrix"))).unwrap_or_default();
        let mut pts = [
            resvg::tiny_skia::Point::from_xy(bbox[0], bbox[1]),
            resvg::tiny_skia::Point::from_xy(bbox[2], bbox[1]),
            resvg::tiny_skia::Point::from_xy(bbox[2], bbox[3]),
            resvg::tiny_skia::Point::from_xy(bbox[0], bbox[3]),
        ];
        m.map_points(&mut pts);
        let (x0, x1) = pts
            .iter()
            .fold((f32::MAX, f32::MIN), |(a, b), p| (a.min(p.x), b.max(p.x)));
        let (y0, y1) = pts
            .iter()
            .fold((f32::MAX, f32::MIN), |(a, b), p| (a.min(p.y), b.max(p.y)));
        if x1 - x0 <= 0.0 || y1 - y0 <= 0.0 {
            return;
        }
        let a = Transform::from_row(
            (rect[2] - rect[0]) / (x1 - x0),
            0.0,
            0.0,
            (rect[3] - rect[1]) / (y1 - y0),
            rect[0],
            rect[1],
        )
        .pre_translate(-x0, -y0);
        let saved = self.gs.ctm;
        self.gs.ctm = saved.pre_concat(a);
        self.form(s, 0);
        self.gs.ctm = saved;
    }

    /// A form XObject's content with its matrix, clipped to its box.
    fn form(&mut self, s: &super::object::Stream, depth: usize) {
        let d = &s.dict;
        let saved = self.gs.clone();
        let saved_stack = self.stack.len();
        self.stack.push(saved.clone());
        if let Some(m) = matrix(&floats(&self.doc.get_in(d, b"Matrix"))) {
            self.gs.ctm = self.gs.ctm.pre_concat(m);
        }
        let bbox = floats(&self.doc.get_in(d, b"BBox"));
        if bbox.len() == 4 {
            if let Some(r) = Rect::from_ltrb(
                bbox[0].min(bbox[2]),
                bbox[1].min(bbox[3]),
                bbox[0].max(bbox[2]),
                bbox[1].max(bbox[3]),
            ) {
                let p = PathBuilder::from_rect(r);
                self.apply_clip(Some(p), FillRule::Winding, self.gs.ctm);
            }
        }
        let resources = self.doc.dict_in(d, b"Resources").unwrap_or_default();
        let (content, cut) = filters::decode(self.doc, s).unwrap_or_default();
        self.partial |= cut;
        let marked = self.marked.len();
        self.run(&content, &resources, depth + 1);
        self.marked.truncate(marked);
        self.stack.truncate(saved_stack);
        self.gs = saved;
    }

    fn draw_image(&mut self, d: &Dict, raw: &[u8], res: &Dict, fill: [f32; 4]) {
        if self.text_only {
            return;
        }
        let Some(img) = image::decode(self.doc, d, raw, res, fill) else {
            self.partial = true;
            return;
        };
        self.partial |= img.partial;
        let (w, h) = (img.pixmap.width() as f32, img.pixmap.height() as f32);
        // The unit square, top row first.
        let ts = self
            .gs
            .ctm
            .pre_concat(Transform::from_row(1.0 / w, 0.0, 0.0, -1.0 / h, 0.0, 1.0));
        let interpolate = self
            .doc
            .get_in(d, b"Interpolate")
            .as_bool()
            .unwrap_or(false);
        let (sx, sy) = ts.get_scale();
        // Enlarged images sampled smoothly; reduced ones too (no aliasing).
        let quality = if interpolate || sx < 1.0 || sy < 1.0 || !(img.stencil) {
            FilterQuality::Bilinear
        } else {
            FilterQuality::Nearest
        };
        let paint = PixmapPaint {
            opacity: if img.stencil { 1.0 } else { self.gs.fill_alpha },
            blend_mode: self.gs.blend,
            quality,
        };
        let mask = self.mask();
        self.pixmap
            .draw_pixmap(0, 0, img.pixmap.as_ref(), &paint, ts, mask.as_deref());
    }

    fn inline_image(&mut self, lx: &mut Lexer, res: &Dict) {
        // Entries up to `ID`, then the data up to `EI`.
        let mut d = Dict::default();
        loop {
            match lx.next() {
                Some(Token::Word(b"ID")) | None => break,
                Some(Token::Obj(Obj::Name(k))) => {
                    if let Some(t) = lx.next() {
                        if let Some(v) = lx.compound(t, 0) {
                            // Abbreviated names expanded where it matters.
                            let v = match (&k[..], &v) {
                                (b"F" | b"Filter", Obj::Name(n)) => {
                                    super::object::name(expand_filter(n))
                                }
                                (b"F" | b"Filter", Obj::Array(a)) => Obj::Array(Rc::new(
                                    a.iter()
                                        .map(|o| {
                                            o.as_name().map_or(o.clone(), |n| {
                                                super::object::name(expand_filter(n))
                                            })
                                        })
                                        .collect(),
                                )),
                                _ => v,
                            };
                            let key: &[u8] = match &k[..] {
                                b"F" => b"Filter",
                                b"DP" => b"DecodeParms",
                                b"BPC" => b"BitsPerComponent",
                                b"CS" => b"ColorSpace",
                                b"W" => b"Width",
                                b"H" => b"Height",
                                b"IM" => b"ImageMask",
                                b"D" => b"Decode",
                                b"I" => b"Interpolate",
                                k => k,
                            };
                            d.0.push((Rc::from(key), v));
                        }
                    }
                }
                Some(_) => {}
            }
        }
        let data = lx.data;
        let start = lx.pos + 1;
        let mut end = start;
        // `EI` between white space, not inside the data.
        while end + 2 <= data.len() {
            if &data[end..end + 2] == b"EI"
                && super::object::is_white(data[end - 1])
                && data
                    .get(end + 2)
                    .is_none_or(|&b| super::object::is_white(b))
            {
                break;
            }
            end += 1;
        }
        lx.pos = (end + 2).min(data.len());
        if self.hidden() {
            return;
        }
        let raw = data
            .get(start.min(end)..end.saturating_sub(1).max(start.min(end)))
            .unwrap_or_default()
            .to_vec();
        let fill = self.gs.fill.rgb();
        self.draw_image(
            &d,
            &raw,
            res,
            [fill[0], fill[1], fill[2], self.gs.fill_alpha],
        );
    }

    /// `/OC /name BDC`: hidden when its group (or membership dictionary)
    /// is off.
    fn oc_hidden(&self, a: &[Obj], res: &Dict) -> bool {
        if a.first().and_then(Obj::as_name) != Some(b"OC") {
            return false;
        }
        let r = match a.get(1) {
            Some(Obj::Name(n)) => self
                .doc
                .dict_in(res, b"Properties")
                .and_then(|p| p.get(n).cloned()),
            Some(o) => Some(o.clone()),
            None => None,
        };
        r.is_some_and(|r| self.ocg_off(&r))
    }

    fn oc_dict_hidden(&self, d: &Dict) -> bool {
        d.get(b"OC").is_some_and(|r| self.ocg_off(r))
    }

    fn ocg_off(&self, r: &Obj) -> bool {
        if let Obj::Ref(n, _) = r {
            if self.hidden_ocgs.contains(n) {
                return true;
            }
        }
        // A membership dictionary: visible if any of its groups is (the
        // default policy).
        let d = self.doc.resolve(r);
        let Some(d) = d.as_dict() else { return false };
        if d.get(b"Type").and_then(Obj::as_name) != Some(b"OCMD") {
            return false;
        }
        let groups: Vec<u32> = match d.get(b"OCGs") {
            Some(Obj::Ref(n, _)) => vec![*n],
            Some(Obj::Array(a)) => a
                .iter()
                .filter_map(|o| {
                    if let Obj::Ref(n, _) = o {
                        Some(*n)
                    } else {
                        None
                    }
                })
                .collect(),
            _ => return false,
        };
        !groups.is_empty() && groups.iter().all(|n| self.hidden_ocgs.contains(n))
    }

    fn font(&mut self, name: &[u8], res: &Dict) -> Option<Rc<Font>> {
        let r = self.doc.dict_in(res, b"Font")?.get(name)?.clone();
        let key = match &r {
            Obj::Ref(n, _) => (*n as usize) << 1,
            // A direct font dictionary: keyed by its (shared) allocation.
            Obj::Dict(d) => Rc::as_ptr(d) as usize | 1,
            _ => return None,
        };
        let obj = self.doc.resolve(&r);
        self.load_font(key, &obj)
    }

    fn load_font(&mut self, key: usize, obj: &Obj) -> Option<Rc<Font>> {
        if let Some(f) = self.fonts.get(&key) {
            return Some(f.clone());
        }
        let font = Rc::new(Font::load(self.doc, obj.as_dict()?));
        self.fonts.insert(key, font.clone());
        Some(font)
    }

    /// Shows string `s` with the current font.
    /// Collects the characters of `s` (text-only mode) and advances the
    /// text position as drawing would. A gap or a new line becomes a space
    /// or a line break.
    fn collect(&mut self, s: &[u8]) {
        let Some(font) = self.gs.font.clone() else {
            return;
        };
        if self.hidden() {
            return;
        }
        let size = self.gs.font_size;
        let hs = self.gs.h_scale;
        for (code, len) in font.codes(s) {
            let at = self.gs.ctm.pre_concat(self.tm);
            let height = (size * at.sy.hypot(at.kx)).abs().max(0.1);
            let (x, y) = (at.tx, at.ty);
            if let Some((ex, ey)) = self.text_end {
                if (y - ey).abs() > height * 0.5 {
                    if !self.text.ends_with('\n') {
                        self.text.push('\n');
                    }
                } else if x - ex > height * 0.2 && !self.text.ends_with([' ', '\n']) {
                    self.text.push(' ');
                }
            }
            if let Some(c) = font.text_char(code) {
                if self.text.len() < MAX_TEXT_BYTES {
                    self.text.push(c);
                }
            }
            let w = font.width(code);
            let space = if len == 1 && code == 32 {
                self.gs.word_spacing
            } else {
                0.0
            };
            if font.vertical {
                self.tm = self
                    .tm
                    .pre_translate(0.0, -(w * size) + self.gs.char_spacing + space);
            } else {
                self.tm = self
                    .tm
                    .pre_translate((w * size + self.gs.char_spacing + space) * hs, 0.0);
            }
            let end = self.gs.ctm.pre_concat(self.tm);
            self.text_end = Some((end.tx, end.ty));
        }
    }

    fn show(&mut self, s: &[u8], res: &Dict, depth: usize) {
        if self.text_only {
            self.collect(s);
            return;
        }
        let Some(font) = self.gs.font.clone() else {
            return;
        };
        let mode = self.gs.render_mode;
        let size = self.gs.font_size;
        let hs = self.gs.h_scale;
        for (code, len) in font.codes(s) {
            let trm = Transform::from_row(size * hs, 0.0, 0.0, size, 0.0, self.gs.rise);
            let glyph_ts = self.gs.ctm.pre_concat(self.tm).pre_concat(trm);
            if !self.hidden() && mode != 3 && mode != 7 {
                if let Some(t3) = &font.type3 {
                    self.type3_glyph(&font, t3, code, glyph_ts, res, depth);
                } else if let Some(path) = font.outline(code) {
                    self.substituted_fonts |= font.substitute.is_some();
                    let path_ts = glyph_ts.pre_concat(font.matrix);
                    if matches!(mode, 0 | 2 | 4 | 6) {
                        self.fill_path(&path, FillRule::Winding, path_ts, depth);
                    }
                    if matches!(mode, 1 | 2 | 5 | 6) {
                        // The line width is in user space, not glyph space.
                        let saved = self.gs.ctm;
                        if let Some(p) = path
                            .clone()
                            .transform(self.tm.pre_concat(trm).pre_concat(font.matrix))
                        {
                            self.stroke_path(&p, saved, depth);
                        }
                    }
                } else if font.missing && !font.substitute.is_some_and(|_| font.blank(code)) {
                    self.missing_fonts = true;
                }
            }
            if mode >= 4 {
                if let Some(path) = font.outline(code) {
                    if let Some(p) = path.transform(glyph_ts.pre_concat(font.matrix)) {
                        let pb = self.text_clip.get_or_insert_with(PathBuilder::new);
                        pb.push_path(&p);
                    }
                }
            }
            // Advance.
            let w = font.width(code);
            let space = if len == 1 && code == 32 {
                self.gs.word_spacing
            } else {
                0.0
            };
            if font.vertical {
                self.tm = self
                    .tm
                    .pre_translate(0.0, -(w * size) + self.gs.char_spacing + space);
            } else {
                self.tm = self
                    .tm
                    .pre_translate((w * size + self.gs.char_spacing + space) * hs, 0.0);
            }
        }
    }

    fn type3_glyph(
        &mut self,
        font: &Font,
        t3: &super::font::Type3,
        code: u32,
        glyph_ts: Transform,
        res: &Dict,
        depth: usize,
    ) {
        let Some(name) = font.glyph_name(code) else {
            return;
        };
        let Some(proc_) = t3.procs.get(name.as_bytes()) else {
            return;
        };
        let Obj::Stream(s) = self.doc.resolve(proc_) else {
            return;
        };
        let (content, _) = filters::decode(self.doc, &s).unwrap_or_default();
        let saved = self.gs.clone();
        let saved_tm = (self.tm, self.tlm);
        let saved_stack = self.stack.len();
        self.stack.push(saved.clone());
        self.gs.ctm = glyph_ts.pre_concat(t3.matrix);
        let resources = if t3.resources.0.is_empty() {
            res.clone()
        } else {
            t3.resources.clone()
        };
        self.run(&content, &resources, depth + 1);
        self.stack.truncate(saved_stack);
        self.gs = saved;
        (self.tm, self.tlm) = saved_tm;
    }
}

use resvg::tiny_skia::PathStroker;

fn to8(v: f32) -> u8 {
    (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8
}

fn expand_filter(n: &[u8]) -> &[u8] {
    match n {
        b"AHx" => b"ASCIIHexDecode",
        b"A85" => b"ASCII85Decode",
        b"LZW" => b"LZWDecode",
        b"Fl" => b"FlateDecode",
        b"RL" => b"RunLengthDecode",
        b"CCF" => b"CCITTFaxDecode",
        b"DCT" => b"DCTDecode",
        n => n,
    }
}

/// Characters collected at most, per document.
const MAX_TEXT_BYTES: usize = 64 << 20;
