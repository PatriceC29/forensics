//! PDF objects and their syntax (ISO 32000-1 §7.2-7.3): a lexer over
//! bytes and a parser building objects, shared by the file structure and
//! content streams. Untrusted input: every nesting is capped, malformed
//! tokens are skipped rather than fatal.

use std::rc::Rc;

/// Nesting of arrays and dictionaries at most.
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Obj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Str(Rc<Vec<u8>>),
    Name(Rc<[u8]>),
    Array(Rc<Vec<Obj>>),
    Dict(Rc<Dict>),
    Stream(Rc<Stream>),
    Ref(u32, u16),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Dict(pub Vec<(Rc<[u8]>, Obj)>);

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Stream {
    pub dict: Dict,
    /// The data as stored (still encoded).
    pub raw: Vec<u8>,
}

impl Dict {
    pub fn get(&self, key: &[u8]) -> Option<&Obj> {
        self.0.iter().find(|(k, _)| &k[..] == key).map(|(_, v)| v)
    }
}

impl Obj {
    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Obj::Int(i) => Some(i as f64),
            Obj::Real(r) => Some(r),
            _ => None,
        }
    }
    pub fn as_f32(&self) -> Option<f32> {
        self.as_f64().map(|v| v as f32)
    }
    pub fn as_int(&self) -> Option<i64> {
        match *self {
            Obj::Int(i) => Some(i),
            Obj::Real(r) => Some(r as i64),
            _ => None,
        }
    }
    pub fn as_name(&self) -> Option<&[u8]> {
        match self {
            Obj::Name(n) => Some(n),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Obj]> {
        match self {
            Obj::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_dict(&self) -> Option<&Dict> {
        match self {
            Obj::Dict(d) => Some(d),
            Obj::Stream(s) => Some(&s.dict),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&[u8]> {
        match self {
            Obj::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Obj::Bool(b) => Some(b),
            _ => None,
        }
    }
}

pub(super) fn name(s: &[u8]) -> Obj {
    Obj::Name(Rc::from(s))
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Token<'a> {
    Obj(Obj),
    /// An operator or other bare word (`obj`, `R`, `re`, ...).
    Word(&'a [u8]),
    ArrayStart,
    ArrayEnd,
    DictStart,
    DictEnd,
    BraceStart,
    BraceEnd,
}

pub(super) fn is_white(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}

pub(super) fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

pub(super) struct Lexer<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(data: &'a [u8], pos: usize) -> Self {
        Lexer { data, pos }
    }

    pub fn skip_white(&mut self) {
        while let Some(&b) = self.data.get(self.pos) {
            if is_white(b) {
                self.pos += 1;
            } else if b == b'%' {
                while let Some(&c) = self.data.get(self.pos) {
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

    fn word(&mut self) -> &'a [u8] {
        let start = self.pos;
        while let Some(&b) = self.data.get(self.pos) {
            if is_white(b) || is_delim(b) {
                break;
            }
            self.pos += 1;
        }
        &self.data[start..self.pos]
    }

    pub fn next(&mut self) -> Option<Token<'a>> {
        self.skip_white();
        let b = *self.data.get(self.pos)?;
        match b {
            b'[' => {
                self.pos += 1;
                Some(Token::ArrayStart)
            }
            b']' => {
                self.pos += 1;
                Some(Token::ArrayEnd)
            }
            b'{' => {
                self.pos += 1;
                Some(Token::BraceStart)
            }
            b'}' => {
                self.pos += 1;
                Some(Token::BraceEnd)
            }
            b'<' if self.data.get(self.pos + 1) == Some(&b'<') => {
                self.pos += 2;
                Some(Token::DictStart)
            }
            b'>' if self.data.get(self.pos + 1) == Some(&b'>') => {
                self.pos += 2;
                Some(Token::DictEnd)
            }
            b'<' => {
                self.pos += 1;
                Some(Token::Obj(Obj::Str(Rc::new(self.hex_string()))))
            }
            b'(' => {
                self.pos += 1;
                Some(Token::Obj(Obj::Str(Rc::new(self.literal_string()))))
            }
            b'/' => {
                self.pos += 1;
                let raw = self.word();
                Some(Token::Obj(Obj::Name(Rc::from(unescape_name(raw)))))
            }
            b')' | b'>' => {
                // Stray closing delimiter: skipped.
                self.pos += 1;
                self.next()
            }
            _ => {
                let w = self.word();
                if w.is_empty() {
                    self.pos += 1;
                    return self.next();
                }
                Some(match w {
                    b"true" => Token::Obj(Obj::Bool(true)),
                    b"false" => Token::Obj(Obj::Bool(false)),
                    b"null" => Token::Obj(Obj::Null),
                    _ => number(w).map_or(Token::Word(w), Token::Obj),
                })
            }
        }
    }

    fn hex_string(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut hi: Option<u8> = None;
        while let Some(&b) = self.data.get(self.pos) {
            self.pos += 1;
            if b == b'>' {
                break;
            }
            let Some(v) = (b as char).to_digit(16) else {
                continue;
            };
            match hi.take() {
                Some(h) => out.push(h << 4 | v as u8),
                None => hi = Some(v as u8),
            }
        }
        if let Some(h) = hi {
            out.push(h << 4);
        }
        out
    }

    fn literal_string(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut depth = 1;
        while let Some(&b) = self.data.get(self.pos) {
            self.pos += 1;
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
                    let Some(&e) = self.data.get(self.pos) else {
                        break;
                    };
                    self.pos += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'\r' => {
                            if self.data.get(self.pos) == Some(&b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut v = u32::from(e - b'0');
                            for _ in 0..2 {
                                match self.data.get(self.pos) {
                                    Some(&d @ b'0'..=b'7') => {
                                        v = v * 8 + u32::from(d - b'0');
                                        self.pos += 1;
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

    /// The next complete object; `None` at the end, or at a token that
    /// isn't one (left consumed).
    pub fn object(&mut self) -> Option<Obj> {
        self.object_at_depth(0)
    }

    fn object_at_depth(&mut self, depth: usize) -> Option<Obj> {
        let t = self.next()?;
        self.compound(t, depth)
    }

    /// Completes `t` into an object (arrays, dictionaries, references).
    pub fn compound(&mut self, t: Token<'a>, depth: usize) -> Option<Obj> {
        if depth > MAX_DEPTH {
            return None;
        }
        match t {
            Token::Obj(Obj::Int(n)) => {
                // `n g R` is a reference.
                let save = self.pos;
                if let (Some(Token::Obj(Obj::Int(g))), Some(Token::Word(b"R"))) =
                    (self.next(), self.next())
                {
                    if (0..=u32::MAX as i64).contains(&n) && (0..=65535).contains(&g) {
                        return Some(Obj::Ref(n as u32, g as u16));
                    }
                }
                self.pos = save;
                Some(Obj::Int(n))
            }
            Token::Obj(o) => Some(o),
            Token::ArrayStart => {
                let mut items = Vec::new();
                loop {
                    match self.next()? {
                        Token::ArrayEnd => break,
                        t => {
                            if let Some(o) = self.compound(t, depth + 1) {
                                items.push(o);
                            }
                        }
                    }
                }
                Some(Obj::Array(Rc::new(items)))
            }
            Token::DictStart => Some(Obj::Dict(Rc::new(self.dict_body(depth)?))),
            _ => None,
        }
    }

    /// A dictionary's entries after `<<`, up to `>>`.
    pub fn dict_body(&mut self, depth: usize) -> Option<Dict> {
        let mut d = Dict::default();
        loop {
            match self.next() {
                None | Some(Token::DictEnd) => break,
                Some(Token::Obj(Obj::Name(k))) => {
                    let save = self.pos;
                    match self.next() {
                        Some(Token::DictEnd) | None => break,
                        Some(t) => match self.compound(t, depth + 1) {
                            Some(v) => d.0.push((k, v)),
                            None => self.pos = save.max(self.pos),
                        },
                    }
                }
                // A key that isn't a name: skipped.
                Some(_) => {}
            }
        }
        Some(d)
    }
}

/// `#xx` escapes of a name decoded.
fn unescape_name(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#' && i + 2 < raw.len() {
            if let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&raw[i + 1..i + 3]).unwrap_or("zz"), 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

/// A number token: integer or real (`-.5`, `3.`, `+12`).
fn number(w: &[u8]) -> Option<Obj> {
    let first = *w.first()?;
    if !(first.is_ascii_digit() || matches!(first, b'+' | b'-' | b'.')) {
        return None;
    }
    let s = std::str::from_utf8(w).ok()?;
    if let Ok(i) = s.parse::<i64>() {
        return Some(Obj::Int(i));
    }
    // Reals; a doubled sign (`--5`, seen in real files) counts once.
    let t = s.trim_start_matches(['+', '-']);
    let neg = s.len() - t.len() > 0 && s.as_bytes()[s.len() - t.len() - 1] == b'-';
    if t.is_empty()
        || !t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || t.bytes().filter(|&b| b == b'.').count() > 1
    {
        return None;
    }
    let v: f64 = if t == "." { 0.0 } else { t.parse().ok()? };
    Some(Obj::Real(if neg { -v } else { v }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_objects() {
        let mut l = Lexer::new(
            b"<< /A [1 2.5 -.5 (x\\(y\\)) <4142> /N#20m] /R 12 0 R /B true >>",
            0,
        );
        let o = l.object().unwrap();
        let d = o.as_dict().unwrap();
        let a = d.get(b"A").unwrap().as_array().unwrap();
        assert_eq!(a[0], Obj::Int(1));
        assert_eq!(a[1], Obj::Real(2.5));
        assert_eq!(a[2], Obj::Real(-0.5));
        assert_eq!(a[3].as_str().unwrap(), b"x(y)");
        assert_eq!(a[4].as_str().unwrap(), b"AB");
        assert_eq!(a[5].as_name().unwrap(), b"N m");
        assert_eq!(d.get(b"R"), Some(&Obj::Ref(12, 0)));
        assert_eq!(d.get(b"B"), Some(&Obj::Bool(true)));
    }

    #[test]
    fn hostile_input_ends() {
        let deep = vec![b'['; 10_000];
        let mut l = Lexer::new(&deep, 0);
        let _ = l.object();
        let mut l = Lexer::new(b"<< /A (unterminated", 0);
        let _ = l.object();
    }
}
