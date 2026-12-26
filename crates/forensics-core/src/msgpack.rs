//! MessagePack (<https://github.com/msgpack/msgpack/blob/master/spec.md>), read from untrusted bytes:
//! every length is checked against the bytes there are, nesting is bounded.

/// A decoded value. Maps keep their order; keys are values too (KeepSafe's are numbers).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Nil,
    Bool(bool),
    Int(i64),
    /// An unsigned number above `i64::MAX`.
    UInt(u64),
    Float(f64),
    Str(String),
    Bin(Vec<u8>),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Ext(i8, Vec<u8>),
}

/// Nesting deeper than this is damage.
const MAX_DEPTH: usize = 64;
/// Values one call decodes at most: a value takes at least one byte but some forty once decoded, so a
/// count bounded by the bytes alone would still let a few hundred megabytes of nils become gigabytes.
const MAX_VALUES: usize = 1 << 20;
/// Elements room is made for before they are read: a count is only what the bytes announce, and
/// containers in one another would each reserve theirs.
const MAX_RESERVED: usize = 1 << 10;

impl Value {
    /// The value of the map's key `key` (a number).
    pub fn get(&self, key: i64) -> Option<&Value> {
        match self {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| matches!(k, Value::Int(i) if *i == key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// The value of the map's key `key` (text).
    pub fn named(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| k.as_str() == Some(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// A number, whole or not.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Int(i) => Some(*i as f64),
            Value::UInt(u) => Some(*u as f64),
            Value::Float(f) => Some(*f),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// The value at the start of `bytes`, and what it took; `None` when it is cut short or damaged.
pub fn decode(bytes: &[u8]) -> Option<(Value, usize)> {
    let (mut at, mut left) = (0, MAX_VALUES);
    let v = value(bytes, &mut at, 0, &mut left)?;
    Some((v, at))
}

/// How many pairs the map `bytes` start with has, and where the first one is: a map too large to be decoded whole
/// is read pair by pair.
pub fn map_header(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut at = 1;
    let count = match *bytes.first()? {
        tag @ 0x80..=0x8f => u64::from(tag & 0x0f),
        0xde => uint(bytes, &mut at, 2)?,
        0xdf => uint(bytes, &mut at, 4)?,
        _ => return None,
    };
    Some((count, at))
}

fn take<'a>(b: &'a [u8], at: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(n)?;
    let s = b.get(*at..end)?;
    *at = end;
    Some(s)
}

fn uint(b: &[u8], at: &mut usize, n: usize) -> Option<u64> {
    Some(
        take(b, at, n)?
            .iter()
            .fold(0u64, |v, x| v << 8 | u64::from(*x)),
    )
}

fn number(u: u64) -> Value {
    i64::try_from(u).map_or(Value::UInt(u), Value::Int)
}

fn value(b: &[u8], at: &mut usize, depth: usize, left: &mut usize) -> Option<Value> {
    if depth > MAX_DEPTH {
        return None;
    }
    *left = left.checked_sub(1)?;
    let tag = *take(b, at, 1)?.first()?;
    let text = |b: &[u8], at: &mut usize, n: usize| -> Option<Value> {
        Some(Value::Str(
            String::from_utf8_lossy(take(b, at, n)?).into_owned(),
        ))
    };
    let bin = |b: &[u8], at: &mut usize, n: usize| -> Option<Value> {
        Some(Value::Bin(take(b, at, n)?.to_vec()))
    };
    // A container's elements: each takes at least one byte, so a count beyond the bytes left is damage.
    let array = |b: &[u8], at: &mut usize, left: &mut usize, n: usize| -> Option<Value> {
        if n > b.len().saturating_sub(*at) || n > *left {
            return None;
        }
        let mut out = Vec::with_capacity(n.min(MAX_RESERVED));
        for _ in 0..n {
            out.push(value(b, at, depth + 1, left)?);
        }
        Some(Value::Array(out))
    };
    let map = |b: &[u8], at: &mut usize, left: &mut usize, n: usize| -> Option<Value> {
        if n > b.len().saturating_sub(*at) / 2 || n.saturating_mul(2) > *left {
            return None;
        }
        let mut out = Vec::with_capacity(n.min(MAX_RESERVED));
        for _ in 0..n {
            let k = value(b, at, depth + 1, left)?;
            out.push((k, value(b, at, depth + 1, left)?));
        }
        Some(Value::Map(out))
    };
    let ext = |b: &[u8], at: &mut usize, n: usize| -> Option<Value> {
        let kind = *take(b, at, 1)?.first()? as i8;
        Some(Value::Ext(kind, take(b, at, n)?.to_vec()))
    };
    let len = |b: &[u8], at: &mut usize, n: usize| uint(b, at, n).map(|v| v as usize);
    Some(match tag {
        0x00..=0x7f => Value::Int(i64::from(tag)),
        0x80..=0x8f => map(b, at, left, usize::from(tag & 0x0f))?,
        0x90..=0x9f => array(b, at, left, usize::from(tag & 0x0f))?,
        0xa0..=0xbf => text(b, at, usize::from(tag & 0x1f))?,
        0xc0 => Value::Nil,
        0xc2 => Value::Bool(false),
        0xc3 => Value::Bool(true),
        0xc4..=0xc6 => {
            let n = len(b, at, 1 << (tag - 0xc4))?;
            bin(b, at, n)?
        }
        0xc7..=0xc9 => {
            let n = len(b, at, 1 << (tag - 0xc7))?;
            ext(b, at, n)?
        }
        0xca => Value::Float(f64::from(f32::from_bits(uint(b, at, 4)? as u32))),
        0xcb => Value::Float(f64::from_bits(uint(b, at, 8)?)),
        0xcc..=0xcf => number(uint(b, at, 1 << (tag - 0xcc))?),
        0xd0 => Value::Int(i64::from(uint(b, at, 1)? as u8 as i8)),
        0xd1 => Value::Int(i64::from(uint(b, at, 2)? as u16 as i16)),
        0xd2 => Value::Int(i64::from(uint(b, at, 4)? as u32 as i32)),
        0xd3 => Value::Int(uint(b, at, 8)? as i64),
        0xd4..=0xd8 => ext(b, at, 1 << (tag - 0xd4))?,
        0xd9..=0xdb => {
            let n = len(b, at, 1 << (tag - 0xd9))?;
            text(b, at, n)?
        }
        0xdc | 0xdd => {
            let n = len(b, at, if tag == 0xdc { 2 } else { 4 })?;
            array(b, at, left, n)?
        }
        0xde | 0xdf => {
            let n = len(b, at, if tag == 0xde { 2 } else { 4 })?;
            map(b, at, left, n)?
        }
        0xe0..=0xff => Value::Int(i64::from(tag as i8)),
        // 0xc1 is never used.
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_of_every_family_are_read() {
        // {7: {999: 1}, 1: "ab", 2: [true, nil, -1, 300, 1.5], 3: bin(2)}
        let bytes = [
            0x84, 0x07, 0x81, 0xcd, 0x03, 0xe7, 0x01, 0x01, 0xa2, b'a', b'b', 0x02, 0x95, 0xc3,
            0xc0, 0xff, 0xcd, 0x01, 0x2c, 0xcb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0, 0x03, 0xc4, 0x02, 9,
            8,
        ];
        let (v, used) = decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(v.get(7).and_then(|m| m.get(999)), Some(&Value::Int(1)));
        assert_eq!(v.get(1).and_then(Value::as_str), Some("ab"));
        assert_eq!(
            v.get(2),
            Some(&Value::Array(vec![
                Value::Bool(true),
                Value::Nil,
                Value::Int(-1),
                Value::Int(300),
                Value::Float(1.5)
            ]))
        );
        assert_eq!(v.get(3), Some(&Value::Bin(vec![9, 8])));
        assert_eq!(
            decode(&[0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
                .unwrap()
                .0,
            Value::UInt(u64::MAX)
        );
    }

    #[test]
    fn a_maps_header_and_its_named_values_are_read() {
        let bytes = [0x82, 0xa1, b'a', 1, 0xa1, b'b', 2];
        assert_eq!(map_header(&bytes), Some((2, 1)));
        let (map, _) = decode(&bytes).unwrap();
        assert_eq!(map.named("b"), Some(&Value::Int(2)));
        assert_eq!(map.named("c"), None);
        assert_eq!(map_header(&[0xdf, 0, 1, 0, 0]), Some((65_536, 5)));
        for not_a_map in [&[][..], &[0x92, 1, 2], &[0xde, 0]] {
            assert_eq!(map_header(not_a_map), None);
        }
    }

    #[test]
    fn damaged_msgpack_never_panics() {
        // Cut short, a length beyond the bytes, a huge count, nesting without end.
        for bad in [
            &[0x92, 0x01][..],
            &[0xdb, 0xff, 0xff, 0xff, 0xff, 0x41],
            &[0xdd, 0xff, 0xff, 0xff, 0xff],
            &[0xdf, 0x7f, 0xff, 0xff, 0xff, 0x01],
            &[0xc1],
            &[],
        ] {
            assert!(decode(bad).is_none(), "{bad:02x?}");
        }
        assert!(decode(&[0x91; 1000]).is_none());
        // A valid array of more values than the budget: refused, never gigabytes of `Value`s.
        let mut many = vec![0xdd];
        many.extend_from_slice(&((MAX_VALUES as u32) + 1).to_be_bytes());
        many.extend(std::iter::repeat_n(0xc0, MAX_VALUES + 1));
        assert!(decode(&many).is_none());
        let mut fits = vec![0xdd];
        fits.extend_from_slice(&1000u32.to_be_bytes());
        fits.extend(std::iter::repeat_n(0xc0, 1000));
        assert!(decode(&fits).is_some());
        let mut seed = 0x1234_5678u32;
        for _ in 0..2000 {
            let bytes: Vec<u8> = (0..40)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect();
            let _ = decode(&bytes);
        }
    }
}
