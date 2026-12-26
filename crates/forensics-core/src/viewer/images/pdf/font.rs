//! Fonts (ISO 32000-1 §9.6-9.7): simple fonts (Type 1, TrueType, Type 3)
//! and composite ones (Type 0 over CIDFontType0/2), their encodings and
//! widths, and glyph outlines from the embedded program -- Type 1 decoded
//! here (`type1`), CFF, TrueType and OpenType through `ttf-parser`.
//! A font with no embedded program can't be drawn (no platform fonts):
//! its text is skipped and said so.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use resvg::tiny_skia::{Path, PathBuilder, Transform};

use super::super::encoding::{self, Base};
use super::super::fonts::{Substitute, Symbols};
use super::super::type1::Type1;
use super::document::Doc;
use super::filters;
use super::object::{Dict, Lexer, Obj, Token};

pub(super) struct Type3 {
    pub procs: Dict,
    pub matrix: Transform,
    pub resources: Dict,
}

enum Program {
    None,
    Type1(Type1),
    Cff(Vec<u8>),
    TrueType(Vec<u8>),
}

/// A composite font's code mapping.
struct Composite {
    /// Code space: (byte length, low, high) ranges.
    ranges: Vec<(usize, u32, u32)>,
    /// Code to CID: ranges (low, high, first cid); none = identity.
    cids: Vec<(u32, u32, u32)>,
    cid_to_gid: Option<Vec<u16>>,
    widths: HashMap<u32, f32>,
    default_width: f32,
}

pub(super) struct Font {
    pub matrix: Transform,
    pub vertical: bool,
    pub missing: bool,
    pub type3: Option<Type3>,
    program: Program,
    /// Simple fonts: code to glyph name, and widths.
    names: Vec<Option<Rc<str>>>,
    first_char: u32,
    widths: Vec<f32>,
    missing_width: f32,
    symbolic: bool,
    composite: Option<Composite>,
    cache: RefCell<HashMap<u32, Option<Path>>>,
    /// A font the file doesn't embed: drawn with the application's own
    /// stand-in, its characters found through `ToUnicode`, the codes
    /// themselves (a Unicode CMap), Symbol/ZapfDingbats' own sets or the
    /// glyph names.
    pub substitute: Option<Substitute>,
    to_unicode: HashMap<u32, u32>,
    unicode_codes: bool,
    explicit_encoding: bool,
}

fn floats(o: &Obj) -> Vec<f32> {
    o.as_array()
        .map(|a| a.iter().map(|x| x.as_f32().unwrap_or(0.0)).collect())
        .unwrap_or_default()
}

impl Font {
    pub fn load(doc: &Doc, d: &Dict) -> Font {
        let subtype = doc
            .get_in(d, b"Subtype")
            .as_name()
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let mut font = Font {
            matrix: Transform::from_scale(0.001, 0.001),
            vertical: false,
            missing: false,
            type3: None,
            program: Program::None,
            names: vec![None; 256],
            first_char: 0,
            widths: Vec::new(),
            missing_width: 0.0,
            symbolic: false,
            composite: None,
            cache: RefCell::default(),
            substitute: None,
            to_unicode: HashMap::new(),
            unicode_codes: false,
            explicit_encoding: d.get(b"Encoding").is_some(),
        };
        if let Obj::Stream(s) = doc.get_in(d, b"ToUnicode") {
            if let Ok((data, _)) = filters::decode(doc, &s) {
                font.to_unicode = parse_to_unicode(&data);
            }
        }
        let base = doc
            .get_in(d, b"BaseFont")
            .as_name()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .unwrap_or_default();
        let stand_in = |desc: &Dict| {
            let flags = doc.get_in(desc, b"Flags").as_int().unwrap_or(0);
            let weight = doc.get_in(desc, b"FontWeight").as_f32().map(f64::from);
            Substitute::pick(&base, flags, weight)
        };
        if subtype == b"Type0" {
            font.load_composite(doc, d);
            if font.missing {
                let desc = doc
                    .get_in(d, b"DescendantFonts")
                    .as_array()
                    .and_then(|a| a.first().map(|o| doc.resolve(o)))
                    .and_then(|o| o.as_dict().cloned())
                    .and_then(|f| doc.dict_in(&f, b"FontDescriptor"))
                    .unwrap_or_default();
                font.substitute = Some(stand_in(&desc));
                font.unicode_codes = doc.get_in(d, b"Encoding").as_name().is_some_and(|n| {
                    let n = String::from_utf8_lossy(n);
                    n.contains("UCS2") || n.contains("UTF16")
                });
            }
            return font;
        }
        font.first_char = doc
            .get_in(d, b"FirstChar")
            .as_int()
            .unwrap_or(0)
            .clamp(0, 255) as u32;
        font.widths = doc.floats(&doc.get_in(d, b"Widths"));
        let desc = doc.dict_in(d, b"FontDescriptor").unwrap_or_default();
        font.missing_width = doc.get_in(&desc, b"MissingWidth").as_f32().unwrap_or(0.0);
        let flags = doc.get_in(&desc, b"Flags").as_int().unwrap_or(0);
        font.symbolic = flags & 4 != 0;
        if subtype == b"Type3" {
            let m = floats(&doc.get_in(d, b"FontMatrix"));
            let matrix = if m.len() == 6 {
                Transform::from_row(m[0], m[1], m[2], m[3], m[4], m[5])
            } else {
                Transform::from_scale(0.001, 0.001)
            };
            font.matrix = matrix;
            font.type3 = Some(Type3 {
                procs: doc.dict_in(d, b"CharProcs").unwrap_or_default(),
                matrix,
                resources: doc.dict_in(d, b"Resources").unwrap_or_default(),
            });
        } else {
            font.program = program(doc, &desc);
            font.missing = matches!(font.program, Program::None);
            // A subset (`ABCDEF+Name`) that lost its program and its
            // `ToUnicode` (a file cut before its tail) has arbitrary codes:
            // drawn as ASCII by a stand-in they read as noise, so nothing is.
            let lost_subset = is_subset_name(&base) && font.to_unicode.is_empty();
            if font.missing && !lost_subset {
                font.substitute = Some(stand_in(&desc));
            }
            if let Program::TrueType(data) = &font.program {
                if let Ok(face) = ttf_parser::Face::parse(data, 0) {
                    let upem = f32::from(face.units_per_em().max(16));
                    font.matrix = Transform::from_scale(1.0 / upem, 1.0 / upem);
                }
            }
            if let Program::Cff(data) = &font.program {
                if let Some(t) = ttf_parser::cff::Table::parse(data) {
                    let m = t.matrix();
                    font.matrix = Transform::from_row(m.sx, m.ky, m.kx, m.sy, m.tx, m.ty);
                }
            }
            if let Program::Type1(t) = &font.program {
                font.matrix = t.matrix;
            }
        }
        // The encoding: the program's own (Type 1), or a base, then
        // differences.
        let base_from_program: Option<Vec<Option<Rc<str>>>> = match &font.program {
            Program::Type1(t) => Some(
                t.encoding
                    .iter()
                    .map(|n| n.as_deref().map(Rc::from))
                    .collect(),
            ),
            _ => None,
        };
        let enc = doc.get_in(d, b"Encoding");
        let (base_name, diffs) = match &enc {
            Obj::Name(n) => (Some(n.to_vec()), None),
            Obj::Dict(e) => (
                doc.get_in(e, b"BaseEncoding").as_name().map(<[u8]>::to_vec),
                doc.get_in(e, b"Differences")
                    .as_array()
                    .map(<[Obj]>::to_vec),
            ),
            _ => (None, None),
        };
        let builtin = |b: Base| -> Vec<Option<Rc<str>>> {
            encoding::names(b).iter().map(|n| n.map(Rc::from)).collect()
        };
        font.names = match base_name.as_deref() {
            Some(b"WinAnsiEncoding") => builtin(Base::WinAnsi),
            Some(b"MacRomanEncoding") => builtin(Base::MacRoman),
            Some(b"StandardEncoding") => builtin(Base::Standard),
            _ => match base_from_program {
                Some(p) if !p.iter().all(Option::is_none) => p,
                _ if matches!(font.program, Program::TrueType(_)) && !font.symbolic => {
                    builtin(Base::WinAnsi)
                }
                _ if font.symbolic && !matches!(font.program, Program::None) => vec![None; 256],
                _ => builtin(Base::Standard),
            },
        };
        if let Some(diffs) = diffs {
            let mut code = 0usize;
            for o in diffs {
                match o {
                    Obj::Int(c) => code = c.clamp(0, 255) as usize,
                    Obj::Name(n) => {
                        if code < 256 {
                            font.names[code] = Some(Rc::from(String::from_utf8_lossy(&n).as_ref()));
                        }
                        code += 1;
                    }
                    _ => {}
                }
            }
        }
        font
    }

    fn load_composite(&mut self, doc: &Doc, d: &Dict) {
        let desc_font = doc
            .get_in(d, b"DescendantFonts")
            .as_array()
            .and_then(|a| a.first().map(|o| doc.resolve(o)))
            .and_then(|o| o.as_dict().cloned())
            .unwrap_or_default();
        let desc = doc
            .dict_in(&desc_font, b"FontDescriptor")
            .unwrap_or_default();
        self.program = program(doc, &desc);
        self.missing = matches!(self.program, Program::None);
        match &self.program {
            Program::TrueType(data) => {
                if let Ok(face) = ttf_parser::Face::parse(data, 0) {
                    let upem = f32::from(face.units_per_em().max(16));
                    self.matrix = Transform::from_scale(1.0 / upem, 1.0 / upem);
                }
            }
            Program::Cff(data) => {
                if let Some(t) = ttf_parser::cff::Table::parse(data) {
                    let m = t.matrix();
                    self.matrix = Transform::from_row(m.sx, m.ky, m.kx, m.sy, m.tx, m.ty);
                }
            }
            _ => {}
        }
        let mut comp = Composite {
            ranges: vec![(2, 0, 0xFFFF)],
            cids: Vec::new(),
            cid_to_gid: None,
            widths: HashMap::new(),
            default_width: doc.get_in(&desc_font, b"DW").as_f32().unwrap_or(1000.0) / 1000.0,
        };
        match doc.get_in(d, b"Encoding") {
            Obj::Name(n) => self.vertical = n.ends_with(b"-V"),
            Obj::Stream(s) => {
                if let Ok((data, _)) = filters::decode(doc, &s) {
                    parse_cmap(&data, &mut comp);
                }
                self.vertical = doc.get_in(&s.dict, b"WMode").as_int() == Some(1);
            }
            _ => {}
        }
        if let Obj::Stream(s) = doc.get_in(&desc_font, b"CIDToGIDMap") {
            if let Ok((data, _)) = filters::decode(doc, &s) {
                comp.cid_to_gid = Some(
                    data.chunks(2)
                        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                        .collect(),
                );
            }
        }
        // W: `c [w1 w2 ...]` or `cfirst clast w`.
        let w = doc.get_in(&desc_font, b"W");
        let items: Vec<Obj> = w
            .as_array()
            .map(|a| a.iter().map(|o| doc.resolve(o)).collect())
            .unwrap_or_default();
        let mut i = 0;
        while i < items.len() && comp.widths.len() < 1_000_000 {
            let first = items[i].as_int().unwrap_or(0).max(0) as u32;
            match items.get(i + 1) {
                Some(Obj::Array(ws)) => {
                    for (k, w) in ws.iter().enumerate() {
                        comp.widths.insert(
                            first + k as u32,
                            doc.resolve(w).as_f32().unwrap_or(0.0) / 1000.0,
                        );
                    }
                    i += 2;
                }
                Some(last) => {
                    let last = last.as_int().unwrap_or(0).max(0) as u32;
                    let w = items.get(i + 2).and_then(Obj::as_f32).unwrap_or(0.0) / 1000.0;
                    for c in first..=last.min(first + 65535) {
                        comp.widths.insert(c, w);
                    }
                    i += 3;
                }
                None => break,
            }
        }
        self.composite = Some(comp);
    }

    /// The character codes of `s`, with their byte lengths.
    pub fn codes(&self, s: &[u8]) -> Vec<(u32, usize)> {
        let Some(c) = &self.composite else {
            return s.iter().map(|&b| (u32::from(b), 1)).collect();
        };
        let mut out = Vec::new();
        let mut i = 0;
        while i < s.len() {
            let mut matched = None;
            for len in 1..=4 {
                if i + len > s.len() {
                    break;
                }
                let v = s[i..i + len]
                    .iter()
                    .fold(0u32, |v, &b| (v << 8) | u32::from(b));
                if c.ranges
                    .iter()
                    .any(|&(l, lo, hi)| l == len && v >= lo && v <= hi)
                {
                    matched = Some((v, len));
                    break;
                }
            }
            let (v, len) = matched.unwrap_or_else(|| {
                let len = c.ranges.first().map_or(2, |r| r.0).min(s.len() - i);
                (
                    s[i..i + len]
                        .iter()
                        .fold(0u32, |v, &b| (v << 8) | u32::from(b)),
                    len.max(1),
                )
            });
            out.push((v, len));
            i += len;
        }
        out
    }

    fn cid(&self, code: u32) -> u32 {
        match &self.composite {
            Some(c) if !c.cids.is_empty() => c
                .cids
                .iter()
                .find(|r| code >= r.0 && code <= r.1)
                .map_or(0, |r| r.2 + (code - r.0)),
            _ => code,
        }
    }

    /// Advance width in text space units (1 = the font size).
    pub fn width(&self, code: u32) -> f32 {
        if let Some(c) = &self.composite {
            let cid = self.cid(code);
            return if self.vertical {
                1.0
            } else {
                c.widths.get(&cid).copied().unwrap_or(c.default_width)
            };
        }
        let w = code
            .checked_sub(self.first_char)
            .and_then(|i| self.widths.get(i as usize).copied());
        let w = w.unwrap_or(self.missing_width);
        if let Some(t3) = &self.type3 {
            // Type 3 widths are in glyph space.
            return w * t3.matrix.sx;
        }
        if w == 0.0 && !self.widths.is_empty() {
            return 0.0;
        }
        if w == 0.0 {
            // No widths: the program's own advance.
            return self.program_advance(code).unwrap_or(0.5);
        }
        w / 1000.0
    }

    fn program_advance(&self, code: u32) -> Option<f32> {
        match &self.program {
            Program::Type1(t) => {
                let name = self.glyph_name(code)?;
                Some(t.advance(&name)? * self.matrix.sx)
            }
            Program::TrueType(data) => {
                let face = ttf_parser::Face::parse(data, 0).ok()?;
                let gid = self.tt_glyph(&face, code)?;
                Some(f32::from(face.glyph_hor_advance(gid)?) * self.matrix.sx)
            }
            Program::None => {
                let ch = self.unicode(code)?;
                Some(self.substitute?.glyph(ch)?.1 / 1000.0)
            }
            _ => None,
        }
    }

    /// The character `code` reads as, for extracting text: its `ToUnicode`
    /// entry, else its glyph name's, else plain ASCII. `None`: unknown.
    pub fn text_char(&self, code: u32) -> Option<char> {
        let u = self
            .to_unicode
            .get(&code)
            .copied()
            .or_else(|| {
                if self.composite.is_some() {
                    return self.unicode_codes.then_some(code);
                }
                self.glyph_name(code).and_then(|n| encoding::unicode(&n))
            })
            .or_else(|| (0x20..0x7F).contains(&code).then_some(code))?;
        char::from_u32(u).filter(|c| !c.is_control() || *c == '\t')
    }

    /// Whether a stand-in drawing nothing for `code` is right (a space).
    pub fn blank(&self, code: u32) -> bool {
        self.unicode(code).is_some_and(|u| {
            char::from_u32(u).is_some_and(char::is_whitespace)
                || self.substitute.and_then(|s| s.glyph(u)).is_some()
        })
    }

    /// The character code `code` stands for (fonts drawn by a stand-in).
    fn unicode(&self, code: u32) -> Option<u32> {
        if let Some(&u) = self.to_unicode.get(&code) {
            return Some(u);
        }
        if self.composite.is_some() {
            return self.unicode_codes.then_some(code);
        }
        let sub = self.substitute?;
        // A symbol font's own set wins over a text encoding named for it
        // (Wingdings is usually declared WinAnsi).
        if !self.explicit_encoding || sub.symbols != Symbols::None {
            if let Some(u) = sub.builtin_unicode(code) {
                return Some(u);
            }
        }
        self.glyph_name(code)
            .and_then(|n| encoding::unicode(&n))
            .or_else(|| (0x20..0x7F).contains(&code).then_some(code))
    }

    pub fn glyph_name(&self, code: u32) -> Option<Rc<str>> {
        self.names.get(code as usize).cloned().flatten()
    }

    /// Glyph `code`'s outline in glyph space (to be mapped by `matrix`).
    pub fn outline(&self, code: u32) -> Option<Path> {
        if let Some(p) = self.cache.borrow().get(&code) {
            return p.clone();
        }
        let path = self.build_outline(code);
        self.cache.borrow_mut().insert(code, path.clone());
        path
    }

    fn build_outline(&self, code: u32) -> Option<Path> {
        let mut b = Builder(PathBuilder::new());
        match &self.program {
            Program::None => {
                let ch = self.unicode(code)?;
                return self.substitute?.glyph(ch)?.0;
            }
            Program::Type1(t) => {
                let name = self.glyph_name(code)?;
                return t.outline(&name);
            }
            Program::Cff(data) => {
                let table = ttf_parser::cff::Table::parse(data)?;
                let gid = if self.composite.is_some() {
                    let cid = self.cid(code);
                    // CID-keyed: the glyph whose CID it is.
                    (0..table.number_of_glyphs())
                        .map(ttf_parser::GlyphId)
                        .find(|&g| table.glyph_cid(g) == Some(cid as u16))
                        .or_else(|| {
                            (cid < u32::from(table.number_of_glyphs()))
                                .then_some(ttf_parser::GlyphId(cid as u16))
                        })?
                } else {
                    // By name; else the program's own encoding.
                    let name = self.glyph_name(code);
                    name.and_then(|n| table.glyph_index_by_name(&n))
                        .or_else(|| {
                            u8::try_from(code)
                                .ok()
                                .and_then(|c| table.glyph_index(c))
                                .filter(|g| g.0 != 0)
                        })
                        .or_else(|| {
                            (code < u32::from(table.number_of_glyphs()))
                                .then_some(ttf_parser::GlyphId(code as u16))
                        })?
                };
                table.outline(gid, &mut b).ok()?;
            }
            Program::TrueType(data) => {
                let face = ttf_parser::Face::parse(data, 0).ok()?;
                let gid = if let Some(c) = &self.composite {
                    let cid = self.cid(code);
                    let g = match &c.cid_to_gid {
                        Some(map) => *map.get(cid as usize)?,
                        None => cid as u16,
                    };
                    ttf_parser::GlyphId(g)
                } else {
                    self.tt_glyph(&face, code)?
                };
                face.outline_glyph(gid, &mut b)?;
            }
        }
        b.0.finish()
    }

    /// A simple TrueType font's glyph for `code` (ISO 32000-1 §9.6.6.4).
    fn tt_glyph(&self, face: &ttf_parser::Face, code: u32) -> Option<ttf_parser::GlyphId> {
        let subtables: Vec<_> = face
            .tables()
            .cmap
            .map(|c| c.subtables.into_iter().collect())
            .unwrap_or_default();
        let find = |platform: ttf_parser::PlatformId, encoding: u16, c: u32| {
            subtables
                .iter()
                .find(|s| s.platform_id == platform && s.encoding_id == encoding)
                .and_then(|s| s.glyph_index(c))
                .filter(|g| g.0 != 0)
        };
        use ttf_parser::PlatformId::{Macintosh, Unicode, Windows};
        if !self.symbolic {
            if let Some(u) = self.glyph_name(code).and_then(|n| encoding::unicode(&n)) {
                if let Some(g) = find(Windows, 1, u)
                    .or_else(|| find(Unicode, 3, u))
                    .or_else(|| find(Unicode, 4, u))
                {
                    return Some(g);
                }
            }
            if let Some(n) = self.glyph_name(code) {
                if let Some(g) = face.glyph_index_by_name(&n) {
                    return Some(g);
                }
            }
        }
        for c in [code, 0xF000 + code, 0xF100 + code, 0xF200 + code] {
            if let Some(g) = find(Windows, 0, c) {
                return Some(g);
            }
        }
        if let Some(g) = find(Macintosh, 0, code) {
            return Some(g);
        }
        if let Some(g) = find(Windows, 1, code) {
            return Some(g);
        }
        (code < u32::from(face.number_of_glyphs())).then_some(ttf_parser::GlyphId(code as u16))
    }
}

/// The embedded font program of a font descriptor.
fn program(doc: &Doc, desc: &Dict) -> Program {
    let data = |k: &[u8]| match doc.get_in(desc, k) {
        Obj::Stream(s) => filters::decode(doc, &s)
            .ok()
            .map(|(d, _)| (d, s.dict.clone())),
        _ => None,
    };
    // The declared kind is often wrong (an OpenType file declared as
    // bare CFF): the content decides.
    let sfnt = |d: Vec<u8>| -> Program {
        match ttf_parser::Face::parse(&d, 0) {
            // CFF inside OpenType: its `CFF ` table.
            Ok(face) if face.tables().cff.is_some() => {
                cff_table(&d).map_or(Program::TrueType(d), Program::Cff)
            }
            _ => Program::TrueType(d),
        }
    };
    let is_sfnt = |d: &[u8]| {
        matches!(
            d.get(..4),
            Some(b"OTTO" | b"true" | b"\0\x01\0\0" | b"ttcf")
        )
    };
    if let Some((d, _)) = data(b"FontFile2") {
        return sfnt(d);
    }
    if let Some((d, _)) = data(b"FontFile3") {
        return if is_sfnt(&d) {
            sfnt(d)
        } else {
            Program::Cff(d)
        };
    }
    if let Some((d, sd)) = data(b"FontFile") {
        let len1 = doc.get_in(&sd, b"Length1").as_int().unwrap_or(0).max(0) as usize;
        if let Some(t) = Type1::parse(&d, len1) {
            return Program::Type1(t);
        }
    }
    Program::None
}

/// The raw `CFF ` table of an OpenType font.
fn cff_table(d: &[u8]) -> Option<Vec<u8>> {
    let n = u16::from_be_bytes([*d.get(4)?, *d.get(5)?]) as usize;
    for i in 0..n {
        let rec = d.get(12 + i * 16..28 + i * 16)?;
        if &rec[..4] == b"CFF " {
            let off = u32::from_be_bytes([rec[8], rec[9], rec[10], rec[11]]) as usize;
            let len = u32::from_be_bytes([rec[12], rec[13], rec[14], rec[15]]) as usize;
            return d.get(off..off.checked_add(len)?).map(<[u8]>::to_vec);
        }
    }
    None
}

/// An embedded CMap: code space ranges and CID mappings.
fn parse_cmap(data: &[u8], c: &mut Composite) {
    let mut lx = Lexer::new(data, 0);
    let mut stack: Vec<Obj> = Vec::new();
    let mut ranges = Vec::new();
    let hexnum = |o: &Obj| {
        o.as_str().map(|s| {
            (
                s.len(),
                s.iter().fold(0u32, |v, &b| (v << 8) | u32::from(b)),
            )
        })
    };
    while let Some(t) = lx.next() {
        match t {
            Token::Word(b"endcodespacerange") => {
                for p in stack.chunks(2) {
                    if let (Some((len, lo)), Some((_, hi))) =
                        (hexnum(&p[0]), p.get(1).and_then(hexnum))
                    {
                        ranges.push((len.clamp(1, 4), lo, hi));
                    }
                }
                stack.clear();
            }
            Token::Word(b"endcidrange") => {
                for p in stack.chunks(3) {
                    if let (Some((_, lo)), Some((_, hi)), Some(cid)) = (
                        hexnum(&p[0]),
                        p.get(1).and_then(hexnum),
                        p.get(2).and_then(Obj::as_int),
                    ) {
                        c.cids.push((lo, hi, cid.max(0) as u32));
                    }
                }
                stack.clear();
            }
            Token::Word(b"endcidchar") => {
                for p in stack.chunks(2) {
                    if let (Some((_, code)), Some(cid)) =
                        (hexnum(&p[0]), p.get(1).and_then(Obj::as_int))
                    {
                        c.cids.push((code, code, cid.max(0) as u32));
                    }
                }
                stack.clear();
            }
            Token::Word(_) => stack.clear(),
            t => {
                if let Some(o) = lx.compound(t, 0) {
                    if stack.len() < 4096 {
                        stack.push(o);
                    }
                }
            }
        }
        if c.cids.len() > 100_000 {
            break;
        }
    }
    if !ranges.is_empty() {
        c.ranges = ranges;
    }
}

/// `ttf-parser`'s outline callbacks into a path.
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

/// A `ToUnicode` CMap: code to (first) character.
fn parse_to_unicode(data: &[u8]) -> HashMap<u32, u32> {
    let mut map = HashMap::new();
    let mut lx = Lexer::new(data, 0);
    let mut stack: Vec<Obj> = Vec::new();
    let num = |o: &Obj| {
        o.as_str()
            .map(|s| s.iter().fold(0u32, |v, &b| (v << 8) | u32::from(b)))
    };
    // UTF-16BE to its first character.
    let first = |o: &Obj| -> Option<u32> {
        let s = o.as_str()?;
        let units: Vec<u16> = s
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect();
        char::decode_utf16(units).next()?.ok().map(u32::from)
    };
    while let Some(t) = lx.next() {
        match t {
            Token::Word(b"endbfchar") => {
                for p in stack.chunks(2) {
                    if let (Some(c), Some(u)) = (num(&p[0]), p.get(1).and_then(first)) {
                        map.insert(c, u);
                    }
                }
                stack.clear();
            }
            Token::Word(b"endbfrange") => {
                for p in stack.chunks(3) {
                    let (Some(lo), Some(hi)) = (num(&p[0]), p.get(1).and_then(num)) else {
                        continue;
                    };
                    let hi = hi.min(lo.saturating_add(0xFFFF));
                    match p.get(2) {
                        Some(Obj::Array(a)) => {
                            for (k, d) in a.iter().enumerate() {
                                if let Some(u) = first(d) {
                                    map.insert(lo + k as u32, u);
                                }
                            }
                        }
                        Some(d) => {
                            if let Some(u) = first(d) {
                                for (k, c) in (lo..=hi).enumerate() {
                                    map.insert(c, u + k as u32);
                                }
                            }
                        }
                        None => {}
                    }
                }
                stack.clear();
            }
            Token::Word(_) => stack.clear(),
            t => {
                if let Some(o) = lx.compound(t, 0) {
                    if stack.len() < 4096 {
                        stack.push(o);
                    }
                }
            }
        }
        if map.len() > 200_000 {
            break;
        }
    }
    map
}

/// `ABCDEF+Name`: the tag of a font subset.
fn is_subset_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() > 7 && b[6] == b'+' && b[..6].iter().all(u8::is_ascii_uppercase)
}

#[cfg(test)]
mod probe {
    use super::*;

    /// `FORENSICS_PDF_FILE=<a PDF>`: for each CFF font program, the outline of
    /// a few glyphs by name -- what a glyph that does not draw says.
    #[test]
    #[ignore]
    fn real_cff_glyphs() {
        let Ok(path) = std::env::var("FORENSICS_PDF_FILE") else {
            return;
        };
        let data = std::fs::read(path).unwrap();
        let doc = Doc::open(&data);
        for n in 1..4000u32 {
            let Obj::Stream(st) = doc.get(n) else {
                continue;
            };
            if st.dict.get(b"Subtype").and_then(Obj::as_name) != Some(b"Type1C") {
                continue;
            }
            let Ok((bytes, _)) = filters::decode(&doc, &st) else {
                continue;
            };
            let Some(table) = ttf_parser::cff::Table::parse(&bytes) else {
                println!("obj {n}: CFF unparsable ({} bytes)", bytes.len());
                continue;
            };
            println!("obj {n}: {} glyphs", table.number_of_glyphs());
            for name in ["i", "l", "j", "t", "dotlessi"] {
                match table.glyph_index_by_name(name) {
                    None => println!("   {name}: no glyph"),
                    Some(g) => {
                        let mut b = Builder(PathBuilder::new());
                        let r = table.outline(g, &mut b);
                        let finished = b.0.finish().is_some();
                        println!(
                            "   {name}: gid {} outline {:?} path {}",
                            g.0,
                            r.map(|_| ()),
                            finished
                        );
                    }
                }
            }
        }
    }
}
