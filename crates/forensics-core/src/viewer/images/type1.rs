//! Type 1 font programs (Adobe Type 1 Font Format): the clear-text part
//! (font matrix, encoding), the `eexec`-encrypted private part (subrs,
//! charstrings), and charstrings interpreted into outlines (hints ignored,
//! flex and `seac` accents drawn).

use std::collections::HashMap;

use resvg::tiny_skia::{Path, PathBuilder, Transform};

use super::encoding::{self, Base};

/// Subroutine nesting and charstring operations at most.
const MAX_CALLS: usize = 16;
const MAX_STEPS: usize = 100_000;

pub(super) struct Type1 {
    pub matrix: Transform,
    pub encoding: Vec<Option<String>>,
    subrs: Vec<Vec<u8>>,
    charstrings: HashMap<String, Vec<u8>>,
}

fn decrypt(data: &[u8], key: u16, skip: usize) -> Vec<u8> {
    let mut r = key;
    let mut out = Vec::with_capacity(data.len());
    for &c in data {
        out.push(c ^ (r >> 8) as u8);
        r = (u16::from(c).wrapping_add(r))
            .wrapping_mul(52845)
            .wrapping_add(22719);
    }
    out.split_off(skip.min(out.len()))
}

/// A charstring or subroutine as stored (`lenIV` bytes of encryption
/// lead-in, or none at -1), decrypted.
pub(super) fn charstring(data: &[u8], len_iv: i64) -> Vec<u8> {
    if len_iv < 0 {
        data.to_vec()
    } else {
        decrypt(data, 4330, len_iv as usize)
    }
}

impl Type1 {
    /// A font from its parts (a PostScript font dictionary), charstrings
    /// and subroutines already decrypted.
    pub fn from_parts(
        matrix: Transform,
        subrs: Vec<Vec<u8>>,
        charstrings: HashMap<String, Vec<u8>>,
    ) -> Type1 {
        Type1 {
            matrix,
            encoding: vec![None; 256],
            subrs,
            charstrings,
        }
    }

    pub fn parse(data: &[u8], len1: usize) -> Option<Type1> {
        // A PFB file's segment headers, if present.
        let data: Vec<u8> = if data.first() == Some(&0x80) {
            let mut out = Vec::new();
            let mut i = 0;
            while i + 6 <= data.len() && data[i] == 0x80 && data[i + 1] != 3 {
                let len = u32::from_le_bytes([data[i + 2], data[i + 3], data[i + 4], data[i + 5]])
                    as usize;
                let end = (i + 6 + len).min(data.len());
                out.extend_from_slice(&data[i + 6..end]);
                i = end;
            }
            out
        } else {
            data.to_vec()
        };
        let clear_end = if len1 > 0 && len1 <= data.len() {
            len1
        } else {
            data.windows(5).position(|w| w == b"eexec").map(|p| p + 5)?
        };
        let clear = &data[..clear_end];
        let mut font = Type1 {
            matrix: Transform::from_scale(0.001, 0.001),
            encoding: vec![None; 256],
            subrs: Vec::new(),
            charstrings: HashMap::new(),
        };
        let text = String::from_utf8_lossy(clear);
        if let Some(at) = text.find("/FontMatrix") {
            let rest = &text[at..];
            if let (Some(a), Some(b)) = (rest.find('['), rest.find(']')) {
                let v: Vec<f32> = rest[a + 1..b.max(a + 1)]
                    .split_whitespace()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                if v.len() == 6 {
                    font.matrix = Transform::from_row(v[0], v[1], v[2], v[3], v[4], v[5]);
                }
            }
        }
        if text.contains("/Encoding StandardEncoding") {
            font.encoding = encoding::names(Base::Standard)
                .iter()
                .map(|n| n.map(str::to_string))
                .collect();
        } else {
            // `dup <code> /<name> put`
            let words: Vec<&str> = text.split_whitespace().collect();
            for w in words.windows(4) {
                if w[0] == "dup" && w[3] == "put" && w[2].starts_with('/') {
                    if let Ok(code) = w[1].parse::<usize>() {
                        if code < 256 {
                            font.encoding[code] = Some(w[2][1..].to_string());
                        }
                    }
                }
            }
        }
        // The encrypted part: binary, or hexadecimal text.
        let mut enc = &data[clear_end..];
        while enc.first().is_some_and(|b| b.is_ascii_whitespace()) {
            enc = &enc[1..];
        }
        let hex = enc.len() >= 4 && enc[..4].iter().all(u8::is_ascii_hexdigit);
        let bin: Vec<u8> = if hex {
            let digits: Vec<u8> = enc
                .iter()
                .filter_map(|&b| (b as char).to_digit(16).map(|d| d as u8))
                .collect();
            digits
                .chunks(2)
                .map(|p| p[0] << 4 | p.get(1).copied().unwrap_or(0))
                .collect()
        } else {
            enc.to_vec()
        };
        let private = decrypt(&bin, 55665, 4);
        font.read_private(&private);
        (!font.charstrings.is_empty()).then_some(font)
    }

    fn read_private(&mut self, p: &[u8]) {
        let len_iv = find_int(p, b"/lenIV").unwrap_or(4);
        let mut i = 0;
        let mut in_charstrings = false;
        // Pending tokens: a name or "dup <index>", then a length.
        let mut last_word: Vec<&[u8]> = Vec::new();
        while i < p.len() {
            // Skip white space.
            if p[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            let start = i;
            while i < p.len() && !p[i].is_ascii_whitespace() {
                i += 1;
            }
            let w = &p[start..i];
            if w == b"/CharStrings" {
                in_charstrings = true;
            }
            if (w == b"RD" || w == b"-|") && last_word.len() >= 2 {
                let len: usize = std::str::from_utf8(last_word[last_word.len() - 1])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let key = last_word[last_word.len() - 2];
                let data_start = i + 1;
                let data_end = (data_start + len).min(p.len());
                let cs = if len_iv < 0 {
                    p[data_start..data_end].to_vec()
                } else {
                    decrypt(&p[data_start..data_end], 4330, len_iv as usize)
                };
                if in_charstrings && key.starts_with(b"/") {
                    self.charstrings
                        .insert(String::from_utf8_lossy(&key[1..]).into_owned(), cs);
                } else if let Ok(idx) = std::str::from_utf8(key).unwrap_or("x").parse::<usize>() {
                    if idx < 65536 {
                        if self.subrs.len() <= idx {
                            self.subrs.resize(idx + 1, Vec::new());
                        }
                        self.subrs[idx] = cs;
                    }
                }
                i = data_end;
                last_word.clear();
                continue;
            }
            last_word.push(w);
            if last_word.len() > 3 {
                last_word.remove(0);
            }
        }
    }

    pub fn advance(&self, name: &str) -> Option<f32> {
        let mut st = Interp::new(self);
        st.run(self.charstrings.get(name)?, 0);
        Some(st.width)
    }

    pub fn outline(&self, name: &str) -> Option<Path> {
        let cs = self
            .charstrings
            .get(name)
            .or_else(|| self.charstrings.get(".notdef"))?;
        let mut st = Interp::new(self);
        st.run(cs, 0);
        st.finish_seac();
        st.path.finish()
    }
}

fn find_int(p: &[u8], key: &[u8]) -> Option<i32> {
    let at = p.windows(key.len()).position(|w| w == key)? + key.len();
    let rest = std::str::from_utf8(&p[at..(at + 16).min(p.len())]).ok()?;
    rest.split_whitespace().next()?.parse().ok()
}

struct Interp<'f> {
    font: &'f Type1,
    stack: Vec<f32>,
    ps: Vec<f32>,
    path: PathBuilder,
    x: f32,
    y: f32,
    width: f32,
    sbx: f32,
    open: bool,
    flex: Option<Vec<(f32, f32)>>,
    steps: usize,
    seac: Option<(f32, f32, f32, u8, u8)>,
    done: bool,
}

impl<'f> Interp<'f> {
    fn new(font: &'f Type1) -> Self {
        Interp {
            font,
            stack: Vec::new(),
            ps: Vec::new(),
            path: PathBuilder::new(),
            x: 0.0,
            y: 0.0,
            width: 0.0,
            sbx: 0.0,
            open: false,
            flex: None,
            steps: 0,
            seac: None,
            done: false,
        }
    }

    fn move_to(&mut self, dx: f32, dy: f32) {
        self.x += dx;
        self.y += dy;
        if let Some(f) = &mut self.flex {
            f.push((self.x, self.y));
            return;
        }
        if self.open {
            self.path.close();
        }
        self.path.move_to(self.x, self.y);
        self.open = true;
    }

    fn line_to(&mut self, dx: f32, dy: f32) {
        if !self.open {
            self.path.move_to(self.x, self.y);
            self.open = true;
        }
        self.x += dx;
        self.y += dy;
        self.path.line_to(self.x, self.y);
    }

    fn curve_to(&mut self, d: [f32; 6]) {
        if !self.open {
            self.path.move_to(self.x, self.y);
            self.open = true;
        }
        let (x1, y1) = (self.x + d[0], self.y + d[1]);
        let (x2, y2) = (x1 + d[2], y1 + d[3]);
        self.x = x2 + d[4];
        self.y = y2 + d[5];
        self.path.cubic_to(x1, y1, x2, y2, self.x, self.y);
    }

    fn run(&mut self, cs: &[u8], depth: usize) {
        if depth > MAX_CALLS {
            return;
        }
        let mut i = 0;
        while i < cs.len() && !self.done {
            self.steps += 1;
            if self.steps > MAX_STEPS || self.stack.len() > 48 {
                self.done = true;
                return;
            }
            let v = cs[i];
            i += 1;
            if v >= 32 {
                let n = match v {
                    32..=246 => i32::from(v) - 139,
                    247..=250 => {
                        let w = i32::from(*cs.get(i).unwrap_or(&0));
                        i += 1;
                        (i32::from(v) - 247) * 256 + w + 108
                    }
                    251..=254 => {
                        let w = i32::from(*cs.get(i).unwrap_or(&0));
                        i += 1;
                        -(i32::from(v) - 251) * 256 - w - 108
                    }
                    _ => {
                        let b = cs
                            .get(i..i + 4)
                            .map_or([0; 4], |s| [s[0], s[1], s[2], s[3]]);
                        i += 4;
                        i32::from_be_bytes(b)
                    }
                };
                self.stack.push(n as f32);
                continue;
            }
            let s = std::mem::take(&mut self.stack);
            let a = |k: usize| s.get(k).copied().unwrap_or(0.0);
            match v {
                // hsbw
                13 => {
                    self.sbx = a(0);
                    self.x = a(0);
                    self.y = 0.0;
                    self.width = a(1);
                }
                21 => self.move_to(a(0), a(1)),
                22 => self.move_to(a(0), 0.0),
                4 => self.move_to(0.0, a(0)),
                5 => self.line_to(a(0), a(1)),
                6 => self.line_to(a(0), 0.0),
                7 => self.line_to(0.0, a(0)),
                8 => self.curve_to([a(0), a(1), a(2), a(3), a(4), a(5)]),
                30 => self.curve_to([0.0, a(0), a(1), a(2), a(3), 0.0]),
                31 => self.curve_to([a(0), 0.0, a(1), a(2), 0.0, a(3)]),
                9 => {
                    if self.open {
                        self.path.close();
                        self.open = false;
                    }
                }
                10 => {
                    let mut s = s;
                    let n = s.pop().unwrap_or(-1.0);
                    self.stack = s;
                    if n >= 0.0 {
                        if let Some(sub) = self.font.subrs.get(n as usize) {
                            self.run(sub, depth + 1);
                        }
                    }
                    continue;
                }
                11 => {
                    self.stack = s;
                    return;
                }
                14 => {
                    self.done = true;
                    if self.open {
                        self.path.close();
                        self.open = false;
                    }
                }
                1 | 3 => {}
                12 => {
                    let e = *cs.get(i).unwrap_or(&0);
                    i += 1;
                    match e {
                        // sbw
                        7 => {
                            self.sbx = a(0);
                            self.x = a(0);
                            self.y = a(1);
                            self.width = a(2);
                        }
                        // seac
                        6 => {
                            self.seac = Some((a(0), a(1), a(2), a(3) as u8, a(4) as u8));
                            self.done = true;
                        }
                        // div
                        12 => {
                            let mut s = s;
                            let d = s.pop().unwrap_or(1.0);
                            let n = s.pop().unwrap_or(0.0);
                            s.push(if d == 0.0 { 0.0 } else { n / d });
                            self.stack = s;
                            continue;
                        }
                        // callothersubr
                        16 => {
                            let mut s = s;
                            let other = s.pop().unwrap_or(0.0) as i32;
                            let n = (s.pop().unwrap_or(0.0).max(0.0) as usize).min(s.len());
                            let args: Vec<f32> = s.split_off(s.len() - n);
                            self.stack = s;
                            match other {
                                1 => self.flex = Some(Vec::new()),
                                0 => {
                                    let pts = self.flex.take().unwrap_or_default();
                                    if pts.len() >= 7 {
                                        if !self.open {
                                            self.path.move_to(pts[0].0, pts[0].1);
                                            self.open = true;
                                        }
                                        self.path.cubic_to(
                                            pts[1].0, pts[1].1, pts[2].0, pts[2].1, pts[3].0,
                                            pts[3].1,
                                        );
                                        self.path.cubic_to(
                                            pts[4].0, pts[4].1, pts[5].0, pts[5].1, pts[6].0,
                                            pts[6].1,
                                        );
                                        (self.x, self.y) = pts[6];
                                    }
                                    // The final point, for `setcurrentpoint`.
                                    self.ps = vec![self.y, self.x];
                                }
                                2 => {}
                                _ => {
                                    // Hint replacement and others: the
                                    // arguments come back through `pop`.
                                    self.ps = args.into_iter().rev().collect();
                                }
                            }
                            continue;
                        }
                        // pop
                        17 => {
                            let mut s = s;
                            s.push(self.ps.pop().unwrap_or(0.0));
                            self.stack = s;
                            continue;
                        }
                        // setcurrentpoint
                        33 => {
                            self.x = a(0);
                            self.y = a(1);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }

    /// An accented glyph: base, then accent moved by its offset.
    fn finish_seac(&mut self) {
        let Some((asb, adx, ady, bchar, achar)) = self.seac.take() else {
            return;
        };
        let std = encoding::names(Base::Standard);
        let (Some(base), Some(accent)) = (std[usize::from(bchar)], std[usize::from(achar)]) else {
            return;
        };
        // Each drawn from its own side bearing; the accent moved by
        // (adx - asb, ady).
        for (name, dx, dy) in [(base, 0.0, 0.0), (accent, adx - asb, ady)] {
            let Some(cs) = self.font.charstrings.get(name) else {
                continue;
            };
            let mut sub = Interp::new(self.font);
            sub.run(cs, 1);
            if let Some(p) = sub
                .path
                .finish()
                .and_then(|p| p.transform(Transform::from_translate(dx, dy)))
            {
                self.path.push_path(&p);
            }
        }
    }
}
