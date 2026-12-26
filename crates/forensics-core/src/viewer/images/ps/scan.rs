//! The PostScript scanner (PLRM §3.2): tokens from a file or string --
//! numbers (radix ones included), names (literal, executable,
//! immediately evaluated), strings (literal, hexadecimal, ASCII85),
//! procedures (built as executable arrays). Malformed input ends the
//! token stream rather than failing.

use std::rc::Rc;

use super::object::{Obj, PsArray, PsFile, PsString};

/// Procedure nesting at most.
const MAX_DEPTH: usize = 256;

fn is_white(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }
    fn skip_white(&mut self) {
        while let Some(b) = self.peek() {
            if is_white(b) {
                self.pos += 1;
            } else if b == b'%' {
                while let Some(c) = self.peek() {
                    if c == b'\n' || c == b'\r' {
                        break;
                    }
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }
    fn word(&mut self) -> &[u8] {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_white(b) || is_delim(b) {
                break;
            }
            self.pos += 1;
        }
        &self.data[start..self.pos]
    }
}

/// The next object of `file`; `None` at its end. `immediate` resolves
/// `//name`.
pub(super) fn token(file: &PsFile, immediate: &mut dyn FnMut(&str) -> Option<Obj>) -> Option<Obj> {
    let data = file.0.borrow().data.clone();
    let pos = file.0.borrow().pos;
    let mut c = Cursor { data: &data, pos };
    let t = next(&mut c, immediate, 0);
    // A token is followed by one consumed white-space character (what
    // `currentfile readhexstring` and `eexec` rely on).
    if t.is_some()
        && c.peek().is_some_and(is_white)
        && !matches!(&t, Some(Obj::Str(..)) | Some(Obj::Array(_, true)))
    {
        if c.peek() == Some(b'\r') && c.data.get(c.pos + 1) == Some(&b'\n') {
            c.pos += 1;
        }
        c.pos += 1;
    }
    file.0.borrow_mut().pos = c.pos;
    t
}

fn next(
    c: &mut Cursor,
    immediate: &mut dyn FnMut(&str) -> Option<Obj>,
    depth: usize,
) -> Option<Obj> {
    c.skip_white();
    let b = c.peek()?;
    let exec_name = |s: &str| Obj::Name(Rc::from(s), true);
    match b {
        b'(' => {
            c.pos += 1;
            Some(Obj::Str(PsString::new(literal(c)), false))
        }
        b'<' if c.data.get(c.pos + 1) == Some(&b'<') => {
            c.pos += 2;
            Some(exec_name("<<"))
        }
        b'<' if c.data.get(c.pos + 1) == Some(&b'~') => {
            c.pos += 2;
            Some(Obj::Str(PsString::new(ascii85(c)), false))
        }
        b'<' => {
            c.pos += 1;
            Some(Obj::Str(PsString::new(hex(c)), false))
        }
        b'>' if c.data.get(c.pos + 1) == Some(&b'>') => {
            c.pos += 2;
            Some(exec_name(">>"))
        }
        b'[' | b']' => {
            c.pos += 1;
            Some(exec_name(if b == b'[' { "[" } else { "]" }))
        }
        b'{' => {
            c.pos += 1;
            if depth > MAX_DEPTH {
                return None;
            }
            let mut items = Vec::new();
            loop {
                c.skip_white();
                match c.peek() {
                    None => break,
                    Some(b'}') => {
                        c.pos += 1;
                        break;
                    }
                    _ => match next(c, immediate, depth + 1) {
                        Some(o) => items.push(o),
                        None => break,
                    },
                }
            }
            Some(Obj::Array(PsArray::new(items), true))
        }
        b'}' | b')' | b'>' => {
            c.pos += 1;
            next(c, immediate, depth)
        }
        b'/' => {
            c.pos += 1;
            if c.peek() == Some(b'/') {
                c.pos += 1;
                let n = String::from_utf8_lossy(c.word()).into_owned();
                return Some(
                    immediate(&n).unwrap_or_else(|| Obj::Name(Rc::from(n.as_str()), true)),
                );
            }
            let n = String::from_utf8_lossy(c.word()).into_owned();
            Some(Obj::Name(Rc::from(n.as_str()), false))
        }
        128..=159 => {
            // Binary tokens aren't supported: skipped.
            c.pos += 1;
            next(c, immediate, depth)
        }
        _ => {
            let w = c.word();
            if w.is_empty() {
                c.pos += 1;
                return next(c, immediate, depth);
            }
            Some(number(w).unwrap_or_else(|| exec_name(&String::from_utf8_lossy(w))))
        }
    }
}

fn number(w: &[u8]) -> Option<Obj> {
    let s = std::str::from_utf8(w).ok()?;
    if let Ok(i) = s.parse::<i64>() {
        return Some(if i.abs() <= i64::from(i32::MAX) {
            Obj::Int(i)
        } else {
            Obj::Real(i as f64)
        });
    }
    if let Some((radix, digits)) = s.split_once('#') {
        let r: u32 = radix.parse().ok().filter(|r| (2..=36).contains(r))?;
        return i64::from_str_radix(digits, r)
            .ok()
            .map(|v| Obj::Int(v & 0xFFFF_FFFF));
    }
    let first = s.as_bytes()[0];
    if !(first.is_ascii_digit() || matches!(first, b'+' | b'-' | b'.')) {
        return None;
    }
    s.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .map(Obj::Real)
}

fn literal(c: &mut Cursor) -> Vec<u8> {
    let mut out = Vec::new();
    let mut depth = 1;
    while let Some(b) = c.peek() {
        c.pos += 1;
        match b {
            b'(' => {
                depth += 1;
                out.push(b);
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                out.push(b);
            }
            b'\\' => {
                let Some(e) = c.peek() else { break };
                c.pos += 1;
                match e {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'\r' => {
                        if c.peek() == Some(b'\n') {
                            c.pos += 1;
                        }
                    }
                    b'\n' => {}
                    b'0'..=b'7' => {
                        let mut v = u32::from(e - b'0');
                        for _ in 0..2 {
                            match c.peek() {
                                Some(d @ b'0'..=b'7') => {
                                    v = v * 8 + u32::from(d - b'0');
                                    c.pos += 1;
                                }
                                _ => break,
                            }
                        }
                        out.push(v as u8);
                    }
                    _ => out.push(e),
                }
            }
            _ => out.push(b),
        }
    }
    out
}

fn hex(c: &mut Cursor) -> Vec<u8> {
    let mut out = Vec::new();
    let mut hi = None;
    while let Some(b) = c.peek() {
        c.pos += 1;
        if b == b'>' {
            break;
        }
        let Some(v) = (b as char).to_digit(16) else {
            continue;
        };
        match hi.take() {
            Some(h) => out.push((h << 4 | v) as u8),
            None => hi = Some(v),
        }
    }
    if let Some(h) = hi {
        out.push((h << 4) as u8);
    }
    out
}

/// ASCII85 up to `~>` (also used by the filter).
pub(super) fn ascii85_until_end(data: &[u8]) -> (Vec<u8>, usize) {
    let mut c = Cursor { data, pos: 0 };
    let out = ascii85(&mut c);
    (out, c.pos)
}

fn ascii85(c: &mut Cursor) -> Vec<u8> {
    let mut out = Vec::new();
    let mut group = [0u8; 5];
    let mut n = 0;
    while let Some(b) = c.peek() {
        c.pos += 1;
        match b {
            b'~' => {
                if c.peek() == Some(b'>') {
                    c.pos += 1;
                }
                break;
            }
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group[n] = b - b'!';
                n += 1;
                if n == 5 {
                    let v = group.iter().fold(0u64, |v, &d| v * 85 + u64::from(d));
                    out.extend_from_slice(&(v as u32).to_be_bytes());
                    n = 0;
                }
            }
            _ => {}
        }
    }
    if n > 1 {
        for g in group.iter_mut().skip(n) {
            *g = 84;
        }
        let v = group.iter().fold(0u64, |v, &d| v * 85 + u64::from(d));
        out.extend_from_slice(&(v as u32).to_be_bytes()[..n - 1]);
    }
    out
}
