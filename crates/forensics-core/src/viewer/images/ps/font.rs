//! Fonts (PLRM §5): font dictionaries, `findfont`/`definefont`/
//! `scalefont`/`makefont`, the `show` family, `stringwidth`, `charpath`.
//! Type 1 glyphs through the shared charstring interpreter
//! (`images::type1`), Type 3 through their `BuildChar`/`BuildGlyph`
//! procedures, Type 42 (TrueType) through `ttf-parser`. A font the file
//! doesn't define can't be drawn (no platform fonts): its text is
//! skipped, said so, and advances by an estimated width.

use std::collections::HashMap;
use std::rc::Rc;

use resvg::tiny_skia::{FillRule, Path, PathBuilder, Transform};

use super::super::encoding::{self, Base};
use super::super::fonts::Substitute;
use super::super::type1::{self, Type1};
use super::graphics::append;
use super::interp::{err, Ctl, Handler, Interp, R};
use super::object::{Key, Obj, PsArray, PsDict, PsString};

/// Width of a glyph of a missing font, in thousandths of an em.
const MISSING_WIDTH: f64 = 550.0;

fn names_array(names: &[Option<&str>]) -> Obj {
    let items = names
        .iter()
        .map(|n| Obj::Name(Rc::from(n.unwrap_or(".notdef")), false))
        .collect();
    Obj::Array(PsArray::new(items), false)
}

/// StandardEncoding and ISOLatin1Encoding.
pub(super) fn install(it: &mut Interp) {
    it.systemdict.put_name(
        "StandardEncoding",
        names_array(encoding::names(Base::Standard)),
    );
    let mut latin1: Vec<Option<&str>> = encoding::names(Base::WinAnsi).to_vec();
    for (code, n) in latin1.iter_mut().enumerate().take(160).skip(127) {
        *n = None;
        let _ = code;
    }
    latin1[39] = Some("quoteright");
    latin1[96] = Some("quoteleft");
    let accents = [
        "dotlessi",
        "grave",
        "acute",
        "circumflex",
        "tilde",
        "macron",
        "breve",
        "dotaccent",
        "dieresis",
        ".notdef",
        "ring",
        "cedilla",
        ".notdef",
        "hungarumlaut",
        "ogonek",
        "caron",
    ];
    for (i, a) in accents.iter().enumerate() {
        latin1[144 + i] = Some(a);
    }
    it.systemdict
        .put_name("ISOLatin1Encoding", names_array(&latin1));
}

fn matrix(d: &PsDict) -> Transform {
    match d.get_name("FontMatrix") {
        Some(Obj::Array(a, _)) => {
            let v = Interp::numbers(&a);
            if v.len() == 6 {
                return Transform::from_row(
                    v[0] as f32,
                    v[1] as f32,
                    v[2] as f32,
                    v[3] as f32,
                    v[4] as f32,
                    v[5] as f32,
                );
            }
            Transform::from_scale(0.001, 0.001)
        }
        _ => Transform::from_scale(0.001, 0.001),
    }
}

fn matrix_obj(m: Transform) -> Obj {
    Obj::Array(
        PsArray::new(
            [m.sx, m.ky, m.kx, m.sy, m.tx, m.ty]
                .iter()
                .map(|&v| Obj::Real(f64::from(v)))
                .collect(),
        ),
        false,
    )
}

/// A copy of `font` with its matrix replaced.
fn derived(font: &PsDict, m: Transform) -> PsDict {
    let d = PsDict::new();
    for (k, v) in font.0.borrow().iter() {
        d.put(k.clone(), v.clone());
    }
    d.put_name("FontMatrix", matrix_obj(m));
    d
}

fn current_font(it: &Interp) -> Result<PsDict, Ctl> {
    match &it.g.gs.font {
        Some(Obj::Dict(d)) => Ok(d.clone()),
        _ => err("invalidfont"),
    }
}

fn find_font(it: &mut Interp, key: Key) -> PsDict {
    if let Some(Obj::Dict(d)) = it.fontdir.get(&key) {
        return d.clone();
    }
    // A font the file doesn't define: a stand-in that draws nothing.
    let d = PsDict::new();
    let name = match &key {
        Key::Name(n) => n.clone(),
        _ => Rc::from("Unknown"),
    };
    d.put_name("FontName", Obj::Name(name, false));
    d.put_name("FontType", Obj::Int(1));
    d.put_name(
        "FontMatrix",
        matrix_obj(Transform::from_scale(0.001, 0.001)),
    );
    d.put_name(
        "Encoding",
        it.systemdict
            .get_name("StandardEncoding")
            .unwrap_or(Obj::Null),
    );
    d.put_name("CharStrings", Obj::Dict(PsDict::new()));
    d.put_name("ForensicsMissing", Obj::Bool(true));
    d.put_name("FID", Obj::FontId(0));
    it.fontdir.put(key, Obj::Dict(d.clone()));
    d
}

/// The Type 1 program of a font dictionary (built once per
/// `CharStrings`).
fn type1_of(it: &mut Interp, font: &PsDict) -> Option<Rc<Type1>> {
    let Some(Obj::Dict(cs)) = font.get_name("CharStrings") else {
        return None;
    };
    let key = cs.ptr();
    if let Some(t) = it.t1_cache.get(&key) {
        return Some(t.clone());
    }
    let private = match font.get_name("Private") {
        Some(Obj::Dict(p)) => Some(p),
        _ => None,
    };
    let len_iv = private
        .as_ref()
        .and_then(|p| p.get_name("lenIV"))
        .and_then(|o| o.num())
        .unwrap_or(4.0) as i64;
    let subrs = match private.as_ref().and_then(|p| p.get_name("Subrs")) {
        Some(Obj::Array(a, _)) => a
            .items()
            .iter()
            .map(|o| match o {
                Obj::Str(s, _) => type1::charstring(&s.bytes(), len_iv),
                _ => Vec::new(),
            })
            .collect(),
        _ => Vec::new(),
    };
    let mut charstrings = HashMap::new();
    for (k, v) in cs.0.borrow().iter() {
        if let (Key::Name(n), Obj::Str(s, _)) = (k, v) {
            charstrings.insert(n.to_string(), type1::charstring(&s.bytes(), len_iv));
        }
    }
    let t = Rc::new(Type1::from_parts(Transform::identity(), subrs, charstrings));
    it.t1_cache.insert(key, t.clone());
    Some(t)
}

/// A Type 42 font's TrueType data (its `sfnts` strings joined).
fn truetype_of(it: &mut Interp, font: &PsDict) -> Option<Rc<Vec<u8>>> {
    let Some(Obj::Array(a, _)) = font.get_name("sfnts") else {
        return None;
    };
    let key = Rc::as_ptr(&a.buf) as usize;
    if let Some(t) = it.tt_cache.get(&key) {
        return Some(t.clone());
    }
    let mut data = Vec::new();
    for o in a.items() {
        if let Obj::Str(s, _) = o {
            let mut b = s.bytes();
            // Strings of odd length carry one padding byte.
            if b.len() % 2 == 1 {
                b.pop();
            }
            data.extend_from_slice(&b);
        }
    }
    let t = Rc::new(data);
    it.tt_cache.insert(key, t.clone());
    Some(t)
}

struct Builder(PathBuilder);

impl ttf_parser::OutlineBuilder for Builder {
    fn move_to(&mut self, x: f32, y: f32) {
        self.0.move_to(x, y);
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.0.line_to(x, y);
    }
    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        self.0.quad_to(x1, y1, x, y);
    }
    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.0.cubic_to(x1, y1, x2, y2, x, y);
    }
    fn close(&mut self) {
        self.0.close();
    }
}

/// What to do with each glyph.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Show,
    Width,
    /// `charpath`, outlines added to the current path.
    Path,
}

fn glyph_name(font: &PsDict, code: u8) -> Option<Rc<str>> {
    match font.get_name("Encoding") {
        Some(Obj::Array(a, _)) => match a.get(usize::from(code)) {
            Some(Obj::Name(n, _)) => Some(n),
            Some(Obj::Str(s, _)) => Some(Rc::from(String::from_utf8_lossy(&s.bytes()).as_ref())),
            _ => None,
        },
        _ => None,
    }
}

/// One glyph at the current point; returns its advance (user space).
fn glyph(
    it: &mut Interp,
    font: &PsDict,
    code: u8,
    name: Option<Rc<str>>,
    mode: Mode,
) -> Result<(f64, f64), Ctl> {
    let fm = matrix(font);
    let name = name.or_else(|| glyph_name(font, code));
    let cur = it.g.gs.current.ok_or(Ctl::Error("nocurrentpoint"))?;
    let (ux, uy) =
        it.g.to_user(cur.0, cur.1)
            .ok_or(Ctl::Error("undefinedresult"))?;
    let glyph_ts =
        it.g.gs
            .ctm
            .pre_translate(ux as f32, uy as f32)
            .pre_concat(fm);
    let user_advance = |w: (f64, f64)| {
        let mut p = resvg::tiny_skia::Point::from_xy(w.0 as f32, w.1 as f32);
        Transform::from_row(fm.sx, fm.ky, fm.kx, fm.sy, 0.0, 0.0)
            .map_points(std::slice::from_mut(&mut p));
        (f64::from(p.x), f64::from(p.y))
    };
    let font_type = font
        .get_name("FontType")
        .and_then(|o| o.num())
        .unwrap_or(1.0) as i64;
    // Glyph outline (glyph space) and advance (glyph units).
    let (outline, width): (Option<Path>, (f64, f64)) = if font
        .get_name("ForensicsMissing")
        .is_some()
    {
        // A font the file doesn't define: the application's stand-in.
        let font_name = match font.get_name("FontName") {
            Some(Obj::Name(n, _)) => n.to_string(),
            _ => String::new(),
        };
        let sub = Substitute::pick(&font_name, 0, None);
        let ch = sub
            .builtin_unicode(u32::from(code))
            .or_else(|| name.as_deref().and_then(encoding::unicode))
            .or_else(|| (0x20..0x7F).contains(&code).then_some(u32::from(code)));
        match ch.and_then(|c| sub.glyph(c)) {
            Some((path, advance)) => {
                if mode == Mode::Show {
                    it.substituted_fonts = true;
                }
                (path, (f64::from(advance), 0.0))
            }
            None => {
                if mode == Mode::Show {
                    it.missing_fonts = true;
                }
                return Ok(user_advance((MISSING_WIDTH, 0.0)));
            }
        }
    } else {
        match font_type {
            3 => {
                if mode == Mode::Width && font.get_name("Metrics").is_none() {
                    // The width needs the procedure run anyway.
                }
                it.g.gsave();
                it.g.gs.ctm = glyph_ts;
                it.g.new_path();
                // The procedure's own current point is its origin.
                it.g.move_to(it.g.to_device(0.0, 0.0));
                it.g.new_path();
                it.t3_width = None;
                let saved_mode = it.t3_mode;
                it.t3_mode = mode == Mode::Show;
                let depth = it.ostack.len();
                let r = if let (Some(proc_), Some(n)) = (font.get_name("BuildGlyph"), name.clone())
                {
                    it.push(Obj::Dict(font.clone()))?;
                    it.push(Obj::Name(n, false))?;
                    it.call(proc_)
                } else if let Some(proc_) = font.get_name("BuildChar") {
                    it.push(Obj::Dict(font.clone()))?;
                    it.push(Obj::Int(i64::from(code)))?;
                    it.call(proc_)
                } else {
                    Ok(())
                };
                it.t3_mode = saved_mode;
                it.ostack.truncate(it.ostack.len().min(depth));
                it.g.grestore();
                match r {
                    Err(Ctl::Error(_) | Ctl::Stop) => it.partial = true,
                    r => r?,
                }
                let w = it.t3_width.take().unwrap_or((0.0, 0.0));
                return Ok(user_advance(w));
            }
            42 => {
                let Some(data) = truetype_of(it, font) else {
                    return Ok((0.0, 0.0));
                };
                let Ok(face) = ttf_parser::Face::parse(&data, 0) else {
                    return Ok((0.0, 0.0));
                };
                let upem = f64::from(face.units_per_em().max(16));
                let gid = match (font.get_name("CharStrings"), &name) {
                    (Some(Obj::Dict(cs)), Some(n)) => cs
                        .get(&Key::Name(n.clone()))
                        .and_then(|o| o.num())
                        .map(|g| ttf_parser::GlyphId(g as u16)),
                    _ => None,
                }
                .or_else(|| name.as_ref().and_then(|n| face.glyph_index_by_name(n)))
                .unwrap_or(ttf_parser::GlyphId(0));
                let mut b = Builder(PathBuilder::new());
                let path = face
                    .outline_glyph(gid, &mut b)
                    .and_then(|_| b.0.finish())
                    .and_then(|p| {
                        p.transform(Transform::from_scale(
                            (1.0 / upem) as f32,
                            (1.0 / upem) as f32,
                        ))
                    });
                let adv = f64::from(face.glyph_hor_advance(gid).unwrap_or(0)) / upem;
                (path, (adv, 0.0))
            }
            _ => {
                let Some(t1) = type1_of(it, font) else {
                    return Ok(user_advance((MISSING_WIDTH, 0.0)));
                };
                let Some(n) = name else { return Ok((0.0, 0.0)) };
                // /Metrics may override the width.
                let w = match font.get_name("Metrics").and_then(|m| {
                    if let Obj::Dict(m) = m {
                        m.get(&Key::Name(n.clone()))
                    } else {
                        None
                    }
                }) {
                    Some(Obj::Array(a, _)) => Interp::numbers(&a).get(1).copied().unwrap_or(0.0),
                    Some(o) if o.num().is_some() => o.num().unwrap_or(0.0),
                    _ => f64::from(t1.advance(&n).unwrap_or(0.0)),
                };
                (t1.outline(&n), (w, 0.0))
            }
        }
    };
    if let Some(path) = outline {
        match mode {
            Mode::Show => {
                let stroked = font.get_name("PaintType").and_then(|o| o.num()) == Some(2.0);
                if let Some(dev) = path.transform(glyph_ts) {
                    let saved = std::mem::take(&mut it.g.gs.path);
                    let cur = it.g.gs.current;
                    it.g.new_path();
                    append(&mut it.g, &dev);
                    if stroked {
                        it.g.stroke();
                    } else {
                        it.g.fill(FillRule::Winding);
                    }
                    it.g.gs.path = saved;
                    it.g.gs.current = cur;
                }
            }
            Mode::Path => {
                if let Some(dev) = path.transform(glyph_ts) {
                    let cur = it.g.gs.current;
                    append(&mut it.g, &dev);
                    it.g.gs.current = cur;
                }
            }
            Mode::Width => {}
        }
    }
    Ok(user_advance(width))
}

/// Shows (or measures, or outlines) `s`; `extra` adds per-glyph
/// adjustments: (code-specific dx/dy for one code, dx/dy for all).
fn show(
    it: &mut Interp,
    s: &[u8],
    mode: Mode,
    adjust: impl Fn(usize, u8) -> (f64, f64),
) -> Result<(f64, f64), Ctl> {
    let font = current_font(it)?;
    let mut total = (0.0, 0.0);
    // Measuring moves a scratch point, not the real one.
    let saved = (it.g.gs.current, it.g.gs.path.len());
    if mode == Mode::Width && it.g.gs.current.is_none() {
        let d = it.g.to_device(0.0, 0.0);
        it.g.gs.current = Some(d);
    }
    for (i, &code) in s.iter().enumerate() {
        let (wx, wy) = glyph(it, &font, code, None, mode)?;
        let (ax, ay) = adjust(i, code);
        let (dx, dy) = (wx + ax, wy + ay);
        total = (total.0 + dx, total.1 + dy);
        let cur = it.g.gs.current.ok_or(Ctl::Error("nocurrentpoint"))?;
        let (ux, uy) =
            it.g.to_user(cur.0, cur.1)
                .ok_or(Ctl::Error("undefinedresult"))?;
        let next = it.g.to_device(ux + dx, uy + dy);
        it.g.gs.current = Some(next);
        if mode == Mode::Path {
            // charpath leaves the current point after the text.
        }
    }
    if mode == Mode::Width {
        it.g.gs.current = saved.0;
        it.g.gs.path.truncate(saved.1);
    }
    Ok(total)
}

fn pop_text(it: &mut Interp) -> Result<Vec<u8>, Ctl> {
    match it.pop()? {
        Obj::Str(s, _) => Ok(s.bytes()),
        Obj::Name(n, _) => Ok(n.as_bytes().to_vec()),
        _ => err("typecheck"),
    }
}

pub(super) fn ops() -> Vec<(&'static str, Handler)> {
    vec![
        ("findfont", |it| {
            let k = it.pop()?.key();
            let f = find_font(it, k);
            it.push(Obj::Dict(f))
        }),
        ("definefont", |it| {
            let f = it.pop_dict()?;
            let k = it.pop()?.key();
            it.next_fid += 1;
            f.put_name("FID", Obj::FontId(it.next_fid));
            it.fontdir.put(k, Obj::Dict(f.clone()));
            it.push(Obj::Dict(f))
        }),
        ("undefinefont", |it| {
            let k = it.pop()?.key();
            it.fontdir.0.borrow_mut().remove(&k);
            Ok(())
        }),
        ("scalefont", |it| {
            let s = it.pop_f32()?;
            let f = it.pop_dict()?;
            let m = matrix(&f).post_scale(s, s);
            it.push(Obj::Dict(derived(&f, m)))
        }),
        ("makefont", |it| {
            let a = it.pop_array()?;
            let v = Interp::numbers(&a);
            if v.len() != 6 {
                return err("rangecheck");
            }
            let f = it.pop_dict()?;
            let m = matrix(&f).post_concat(Transform::from_row(
                v[0] as f32,
                v[1] as f32,
                v[2] as f32,
                v[3] as f32,
                v[4] as f32,
                v[5] as f32,
            ));
            it.push(Obj::Dict(derived(&f, m)))
        }),
        ("setfont", |it| {
            let f = it.pop_dict()?;
            it.g.gs.font = Some(Obj::Dict(f));
            Ok(())
        }),
        ("currentfont", |it| {
            let f =
                it.g.gs
                    .font
                    .clone()
                    .unwrap_or_else(|| Obj::Dict(PsDict::new()));
            it.push(f)
        }),
        ("rootfont", |it| {
            let f =
                it.g.gs
                    .font
                    .clone()
                    .unwrap_or_else(|| Obj::Dict(PsDict::new()));
            it.push(f)
        }),
        ("selectfont", |it| {
            let size = it.pop()?;
            let k = it.pop()?.key();
            let f = find_font(it, k);
            let m = match size {
                Obj::Array(a, _) => {
                    let v = Interp::numbers(&a);
                    if v.len() != 6 {
                        return err("rangecheck");
                    }
                    matrix(&f).post_concat(Transform::from_row(
                        v[0] as f32,
                        v[1] as f32,
                        v[2] as f32,
                        v[3] as f32,
                        v[4] as f32,
                        v[5] as f32,
                    ))
                }
                o => {
                    let s = o.num().ok_or(Ctl::Error("typecheck"))? as f32;
                    matrix(&f).post_scale(s, s)
                }
            };
            it.g.gs.font = Some(Obj::Dict(derived(&f, m)));
            Ok(())
        }),
        ("show", |it| {
            let s = pop_text(it)?;
            show(it, &s, Mode::Show, |_, _| (0.0, 0.0)).map(|_| ())
        }),
        ("ashow", |it| {
            let s = pop_text(it)?;
            let ay = it.pop_num()?;
            let ax = it.pop_num()?;
            show(it, &s, Mode::Show, |_, _| (ax, ay)).map(|_| ())
        }),
        ("widthshow", |it| {
            let s = pop_text(it)?;
            let ch = it.pop_int()? as u8;
            let cy = it.pop_num()?;
            let cx = it.pop_num()?;
            show(it, &s, Mode::Show, |_, c| {
                if c == ch {
                    (cx, cy)
                } else {
                    (0.0, 0.0)
                }
            })
            .map(|_| ())
        }),
        ("awidthshow", |it| {
            let s = pop_text(it)?;
            let ay = it.pop_num()?;
            let ax = it.pop_num()?;
            let ch = it.pop_int()? as u8;
            let cy = it.pop_num()?;
            let cx = it.pop_num()?;
            show(it, &s, Mode::Show, |_, c| {
                if c == ch {
                    (cx + ax, cy + ay)
                } else {
                    (ax, ay)
                }
            })
            .map(|_| ())
        }),
        ("kshow", |it| {
            let s = pop_text(it)?;
            let p = it.pop_proc()?;
            for (i, &c) in s.iter().enumerate() {
                show(it, &[c], Mode::Show, |_, _| (0.0, 0.0))?;
                if let Some(&next) = s.get(i + 1) {
                    it.push(Obj::Int(i64::from(c)))?;
                    it.push(Obj::Int(i64::from(next)))?;
                    it.call(p.clone())?;
                }
            }
            Ok(())
        }),
        ("xshow", |it| xyshow(it, true, false)),
        ("yshow", |it| xyshow(it, false, true)),
        ("xyshow", |it| xyshow(it, true, true)),
        ("cshow", |it| {
            let s = pop_text(it)?;
            let p = it.pop_proc()?;
            let font = current_font(it)?;
            for &c in &s {
                let (wx, wy) = {
                    let saved = (it.g.gs.current, it.g.gs.path.len());
                    if it.g.gs.current.is_none() {
                        it.g.gs.current = Some(it.g.to_device(0.0, 0.0));
                    }
                    let w = glyph(it, &font, c, None, Mode::Width)?;
                    it.g.gs.current = saved.0;
                    it.g.gs.path.truncate(saved.1);
                    w
                };
                it.push(Obj::Int(i64::from(c)))?;
                it.push(Obj::Real(wx))?;
                it.push(Obj::Real(wy))?;
                it.call(p.clone())?;
            }
            Ok(())
        }),
        ("glyphshow", |it| {
            let n = match it.pop()? {
                Obj::Name(n, _) => n,
                _ => return err("typecheck"),
            };
            let font = current_font(it)?;
            let (dx, dy) = glyph(it, &font, 0, Some(n), Mode::Show)?;
            let cur = it.g.gs.current.ok_or(Ctl::Error("nocurrentpoint"))?;
            let (ux, uy) =
                it.g.to_user(cur.0, cur.1)
                    .ok_or(Ctl::Error("undefinedresult"))?;
            it.g.gs.current = Some(it.g.to_device(ux + dx, uy + dy));
            Ok(())
        }),
        ("stringwidth", |it| {
            let s = pop_text(it)?;
            let (wx, wy) = show(it, &s, Mode::Width, |_, _| (0.0, 0.0))?;
            it.push(Obj::Real(wx))?;
            it.push(Obj::Real(wy))
        }),
        ("charpath", |it| {
            it.pop_bool()?;
            let s = pop_text(it)?;
            show(it, &s, Mode::Path, |_, _| (0.0, 0.0)).map(|_| ())
        }),
        ("setcachedevice", |it| {
            for _ in 0..4 {
                it.pop_num()?;
            }
            let wy = it.pop_num()?;
            let wx = it.pop_num()?;
            it.t3_width = Some((wx, wy));
            Ok(())
        }),
        ("setcachedevice2", |it| {
            for _ in 0..8 {
                it.pop_num()?;
            }
            let wy = it.pop_num()?;
            let wx = it.pop_num()?;
            it.t3_width = Some((wx, wy));
            Ok(())
        }),
        ("setcharwidth", |it| {
            let wy = it.pop_num()?;
            let wx = it.pop_num()?;
            it.t3_width = Some((wx, wy));
            Ok(())
        }),
    ]
}

/// `xshow`/`yshow`/`xyshow`: explicit displacements after each glyph.
fn xyshow(it: &mut Interp, x: bool, y: bool) -> R {
    let disp = match it.pop()? {
        Obj::Array(a, _) => Interp::numbers(&a),
        Obj::Str(s, _) => {
            // An encoded number string: not supported, plain show.
            let _ = PsString::new(s.bytes());
            Vec::new()
        }
        _ => return err("typecheck"),
    };
    let s = pop_text(it)?;
    let font = current_font(it)?;
    let per = if x && y { 2 } else { 1 };
    for (i, &c) in s.iter().enumerate() {
        glyph(it, &font, c, None, Mode::Show)?;
        let d = |k: usize| disp.get(i * per + k).copied().unwrap_or(0.0);
        let (dx, dy) = match (x, y) {
            (true, true) => (d(0), d(1)),
            (true, false) => (d(0), 0.0),
            _ => (0.0, d(0)),
        };
        let cur = it.g.gs.current.ok_or(Ctl::Error("nocurrentpoint"))?;
        let (ux, uy) =
            it.g.to_user(cur.0, cur.1)
                .ok_or(Ctl::Error("undefinedresult"))?;
        it.g.gs.current = Some(it.g.to_device(ux + dx, uy + dy));
    }
    Ok(())
}
