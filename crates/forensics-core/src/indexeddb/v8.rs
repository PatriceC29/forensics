//! V8's `ValueSerializer` format, as Chromium stores a JavaScript value in
//! IndexedDB (inside Blink's own wrapper): enough of it to read the plain data
//! of a web application -- objects, arrays, maps, sets, strings, numbers,
//! dates, buffers. A **host object** (a `CryptoKey`, a `Blob`...) is an error:
//! the record holding it is not read, and the others are.
//!
//! The bytes are untrusted: nesting, the number of values and every length are
//! bounded, a reference is not followed, and nothing is sized by what the
//! stream announces.

/// Nesting allowed.
const MAX_DEPTH: usize = 64;
/// Values read of one stream at most.
const MAX_VALUES: usize = 2_000_000;

/// A JavaScript value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Undefined,
    Null,
    Bool(bool),
    Int(i64),
    Double(f64),
    String(String),
    /// Milliseconds since the Unix epoch.
    Date(f64),
    /// An `ArrayBuffer`, or the bytes a typed array views.
    Bytes(Vec<u8>),
    /// A dense array, a set.
    Array(Vec<Value>),
    /// An object, a sparse array or a map, in the order it was written (keys
    /// that are not strings are written as text).
    Object(Vec<(String, Value)>),
}

impl Value {
    /// The property `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Text: a string (`undefined` and `null` are none).
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// A number as an integer (a double that is one too).
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            Value::Double(d) if d.is_finite() && d.fract() == 0.0 && d.abs() < 9.0e15 => {
                Some(*d as i64)
            }
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Int(n) => Some(*n as f64),
            Value::Double(d) | Value::Date(d) => Some(*d),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The text of property `key`.
    pub fn str_of(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str().filter(|s| !s.is_empty())
    }

    /// The elements of an array or set, the values of an object (an array
    /// written as an object, `{0: a, 1: b}`).
    pub fn items(&self) -> Vec<&Value> {
        match self {
            Value::Array(items) => items.iter().collect(),
            Value::Object(entries) => entries.iter().map(|(_, v)| v).collect(),
            _ => Vec::new(),
        }
    }

    /// The keys of an object.
    pub fn keys(&self) -> Vec<&str> {
        match self {
            Value::Object(entries) => entries.iter().map(|(k, _)| k.as_str()).collect(),
            _ => Vec::new(),
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    version: u64,
    values: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.at).copied()
    }

    fn varint(&mut self) -> Option<u64> {
        let mut result = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = self.u8()?;
            result |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte < 0x80 {
                return Some(result);
            }
        }
        None
    }

    fn bytes(&mut self, n: u64) -> Option<&[u8]> {
        let n = usize::try_from(n).ok()?;
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }

    fn double(&mut self) -> Option<f64> {
        Some(f64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }

    fn zigzag(&mut self) -> Option<i64> {
        let n = self.varint()?;
        Some(((n >> 1) as i64) ^ -((n & 1) as i64))
    }

    /// The next tag, padding skipped.
    fn tag(&mut self) -> Option<u8> {
        loop {
            let t = self.u8()?;
            if t != 0 {
                return Some(t);
            }
        }
    }

    fn key_text(v: &Value) -> String {
        match v {
            Value::String(s) => s.clone(),
            Value::Int(n) => n.to_string(),
            Value::Double(d) => d.to_string(),
            _ => String::new(),
        }
    }

    /// A view (`V`): its offset and length in its buffer, when one follows.
    fn view_range(&mut self) -> Option<Option<(usize, usize)>> {
        if self.peek() != Some(b'V') {
            return Some(None);
        }
        self.at += 1;
        let _kind = self.u8()?;
        let offset = usize::try_from(self.varint()?).ok()?;
        let length = usize::try_from(self.varint()?).ok()?;
        if self.version >= 14 {
            self.varint()?;
        }
        Some(Some((offset, offset.checked_add(length)?)))
    }

    /// A buffer's view (`V`, after the `B` of its buffer), when there is one.
    fn view(&mut self, buffer: Vec<u8>) -> Option<Value> {
        match self.view_range()? {
            None => Some(Value::Bytes(buffer)),
            Some((start, end)) => Some(Value::Bytes(buffer.get(start..end)?.to_vec())),
        }
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.values += 1;
        if self.values > MAX_VALUES {
            return None;
        }
        Some(match self.tag()? {
            // Prefixes count as a level: a stream of nothing but them is no
            // way round the bound.
            0xff => {
                self.version = self.varint()?;
                return self.value(depth + 1);
            }
            b'?' => {
                self.varint()?;
                return self.value(depth + 1);
            }
            b'_' => Value::Undefined,
            b'0' => Value::Null,
            b'T' | b'y' => Value::Bool(true),
            b'F' | b'x' => Value::Bool(false),
            b'I' => Value::Int(self.zigzag()?),
            b'U' => Value::Int(i64::try_from(self.varint()?).ok()?),
            b'N' | b'n' => Value::Double(self.double()?),
            b'D' => Value::Date(self.double()?),
            b'Z' | b'z' => {
                // A big integer: its bitfield (sign, byte length) and digits.
                let bits = self.varint()?;
                self.bytes(bits >> 1)?;
                Value::Undefined
            }
            b'"' => {
                let n = self.varint()?;
                Value::String(self.bytes(n)?.iter().map(|b| char::from(*b)).collect())
            }
            b'S' => {
                let n = self.varint()?;
                Value::String(String::from_utf8_lossy(self.bytes(n)?).into_owned())
            }
            b'c' => {
                let n = self.varint()?;
                let units: Vec<u16> = self
                    .bytes(n)?
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                Value::String(String::from_utf16_lossy(&units))
            }
            b's' => return self.value(depth + 1),
            // A reference to an object read before: not followed (nor the view
            // of it that may follow, a buffer shared by several typed arrays).
            b'^' => {
                self.varint()?;
                self.view_range()?;
                Value::Undefined
            }
            b'o' => {
                let mut entries = Vec::new();
                loop {
                    if self.peek()? == b'{' {
                        self.at += 1;
                        self.varint()?;
                        break Value::Object(entries);
                    }
                    let key = self.value(depth + 1)?;
                    let value = self.value(depth + 1)?;
                    entries.push((Self::key_text(&key), value));
                }
            }
            b'A' => {
                let length = self.varint()?;
                let mut items = Vec::new();
                for _ in 0..length {
                    if self.peek()? == b'-' {
                        self.at += 1;
                        self.values += 1;
                        if self.values > MAX_VALUES {
                            return None;
                        }
                        items.push(Value::Undefined);
                    } else {
                        items.push(self.value(depth + 1)?);
                    }
                }
                // Properties that are not elements, then the end.
                loop {
                    if self.peek()? == b'$' {
                        self.at += 1;
                        self.varint()?;
                        self.varint()?;
                        break Value::Array(items);
                    }
                    self.value(depth + 1)?;
                    self.value(depth + 1)?;
                }
            }
            b'a' => {
                self.varint()?;
                let mut entries = Vec::new();
                loop {
                    if self.peek()? == b'@' {
                        self.at += 1;
                        self.varint()?;
                        self.varint()?;
                        break Value::Object(entries);
                    }
                    let key = self.value(depth + 1)?;
                    let value = self.value(depth + 1)?;
                    entries.push((Self::key_text(&key), value));
                }
            }
            b';' => {
                let mut entries = Vec::new();
                loop {
                    if self.peek()? == b':' {
                        self.at += 1;
                        self.varint()?;
                        break Value::Object(entries);
                    }
                    let key = self.value(depth + 1)?;
                    let value = self.value(depth + 1)?;
                    entries.push((Self::key_text(&key), value));
                }
            }
            b'\'' => {
                let mut items = Vec::new();
                loop {
                    if self.peek()? == b',' {
                        self.at += 1;
                        self.varint()?;
                        break Value::Array(items);
                    }
                    items.push(self.value(depth + 1)?);
                }
            }
            b'B' => {
                let n = self.varint()?;
                let buffer = self.bytes(n)?.to_vec();
                return self.view(buffer);
            }
            _ => return None,
        })
    }
}

/// The value a V8 stream (`FF <version> <value>`) holds.
pub fn parse(bytes: &[u8]) -> Option<Value> {
    let mut r = Reader {
        b: bytes,
        at: 0,
        version: 0,
        values: 0,
    };
    r.value(0)
}

#[cfg(test)]
mod tests;
