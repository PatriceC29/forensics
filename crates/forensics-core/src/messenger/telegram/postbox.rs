//! Telegram's `Postbox` encoding: the values of its `db_sqlite` tables are
//! sequences of `key (short string) | type (u8) | value`, little-endian, an
//! object being `type hash (i32) | length (i32) | its own key/value sequence`.
//! The type hash is the 32-bit MurmurHash3 (seed 4157243346) of the Swift class
//! name -- how a reader knows a `TelegramMediaFile` from a `TelegramMediaImage`.
//! Format as the open-source clients and the forensic parsers (iLEAPP's
//! `telegramMessages`) describe it, written again here.
//!
//! Untrusted bytes: every length is checked against what is left, depth and
//! counts are capped, nothing panics.

const MAX_DEPTH: usize = 12;
const MAX_FIELDS: usize = 4096;

/// A decoded value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int32(i32),
    Int64(i64),
    Bool(bool),
    Double(f64),
    String(String),
    Object(Object),
    Int32Array(Vec<i32>),
    Int64Array(Vec<i64>),
    ObjectArray(Vec<Object>),
    ObjectDictionary(Vec<(Object, Object)>),
    Bytes(Vec<u8>),
    Nil,
    StringArray(Vec<String>),
    BytesArray(Vec<Vec<u8>>),
}

/// An object: its type hash and its fields in the order they were written.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Object {
    pub kind: i32,
    pub fields: Vec<(String, Value)>,
}

impl Object {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn string(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::String(s) if !s.is_empty() => Some(s),
            _ => None,
        }
    }
    pub fn int(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            Value::Int32(v) => Some(i64::from(*v)),
            Value::Int64(v) => Some(*v),
            Value::Bool(b) => Some(i64::from(*b)),
            _ => None,
        }
    }
    pub fn double(&self, key: &str) -> Option<f64> {
        match self.get(key)? {
            Value::Double(v) => Some(*v),
            _ => None,
        }
    }
    #[cfg(test)]
    pub fn bytes(&self, key: &str) -> Option<&[u8]> {
        match self.get(key)? {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn object(&self, key: &str) -> Option<&Object> {
        match self.get(key)? {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }
    pub fn objects(&self, key: &str) -> &[Object] {
        match self.get(key) {
            Some(Value::ObjectArray(o)) => o,
            _ => &[],
        }
    }
}

/// The 32-bit MurmurHash3 (x86) of `data`, as a signed integer.
pub fn murmur3(data: &[u8], seed: u32) -> i32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut k = 0u32;
        for (i, b) in tail.iter().enumerate() {
            k |= u32::from(*b) << (8 * i);
        }
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h as i32
}

/// The type hash of a Telegram class name.
pub fn type_hash(name: &str) -> i32 {
    murmur3(name.as_bytes(), 4_157_243_346)
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.data.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    /// A length that cannot be more than the bytes left (each item is a byte at least).
    fn count(&mut self) -> Option<usize> {
        let n = usize::try_from(self.i32()?).ok()?;
        (n <= self.data.len() - self.at).then_some(n)
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.count()?;
        self.take(n)
    }
    fn string(&mut self) -> Option<String> {
        Some(String::from_utf8_lossy(self.bytes()?).into_owned())
    }
    fn object(&mut self, depth: usize) -> Option<Object> {
        let kind = self.i32()?;
        let data = self.bytes()?;
        Some(Object {
            kind,
            fields: fields(data, depth + 1)?,
        })
    }
    fn value(&mut self, depth: usize) -> Option<Value> {
        Some(match self.u8()? {
            0 => Value::Int32(self.i32()?),
            1 => Value::Int64(self.i64()?),
            2 => Value::Bool(self.u8()? != 0),
            3 => Value::Double(f64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            4 => Value::String(self.string()?),
            5 => Value::Object(self.object(depth)?),
            6 => {
                let n = self.count()?.min(self.data.len() / 4);
                Value::Int32Array((0..n).map(|_| self.i32()).collect::<Option<_>>()?)
            }
            7 => {
                let n = self.count()?.min(self.data.len() / 8);
                Value::Int64Array((0..n).map(|_| self.i64()).collect::<Option<_>>()?)
            }
            8 => {
                let n = self.count()?;
                Value::ObjectArray((0..n).map(|_| self.object(depth)).collect::<Option<_>>()?)
            }
            9 => {
                let n = self.count()?;
                Value::ObjectDictionary(
                    (0..n)
                        .map(|_| Some((self.object(depth)?, self.object(depth)?)))
                        .collect::<Option<_>>()?,
                )
            }
            10 => Value::Bytes(self.bytes()?.to_vec()),
            11 => Value::Nil,
            12 => {
                let n = self.count()?;
                Value::StringArray((0..n).map(|_| self.string()).collect::<Option<_>>()?)
            }
            13 => {
                let n = self.count()?;
                Value::BytesArray(
                    (0..n)
                        .map(|_| self.bytes().map(<[u8]>::to_vec))
                        .collect::<Option<_>>()?,
                )
            }
            _ => return None,
        })
    }
}

fn fields(data: &[u8], depth: usize) -> Option<Vec<(String, Value)>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let mut r = Reader { data, at: 0 };
    let mut out = Vec::new();
    while r.at < data.len() {
        let len = usize::from(r.u8()?);
        let key = String::from_utf8_lossy(r.take(len)?).into_owned();
        out.push((key, r.value(depth)?));
        if out.len() > MAX_FIELDS {
            return None;
        }
    }
    Some(out)
}

/// The type hash of the object a Postbox value holds, read without decoding
/// it: `None` when the value does not start with its key `_` (then
/// [`decode_root`] looks for it further in).
pub fn root_kind(data: &[u8]) -> Option<i32> {
    let mut r = Reader { data, at: 0 };
    let len = usize::from(r.u8()?);
    (r.take(len)? == b"_" && r.u8()? == 5)
        .then(|| r.i32())
        .flatten()
}

/// The object a Postbox value holds (key `_`), or `None` when it is damaged.
pub fn decode_root(data: &[u8]) -> Option<Object> {
    match fields(data, 0)?.into_iter().find(|(k, _)| k == "_")?.1 {
        Value::Object(o) => Some(o),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
