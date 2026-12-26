//! A small CBOR (RFC 8949) reader for what X's direct-message store keeps in its `contents`
//! columns: maps, arrays and strings (definite or indefinite), integers, booleans, `null`,
//! floats, bytes (shown as hexadecimal text), tags (the value they wrap). Read as JSON.
//!
//! Untrusted bytes: depth is capped, every announced length is checked against the bytes left
//! (nothing is allocated from a number read on disk), the number of values is capped.

use serde_json::{Map, Number, Value};

/// Nesting allowed.
const MAX_DEPTH: usize = 32;
/// Values read at most.
const MAX_VALUES: usize = 100_000;

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    values: usize,
}

/// The CBOR item at the start of `bytes`, as JSON; `None` for bytes that are not one.
pub fn decode(bytes: &[u8]) -> Option<Value> {
    Reader {
        bytes,
        at: 0,
        values: 0,
    }
    .item(0)
}

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(b)
    }

    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(s)
    }

    /// The argument of an item whose additional information is `ai` (`None`: indefinite).
    fn argument(&mut self, ai: u8) -> Option<Option<u64>> {
        Some(Some(match ai {
            0..=23 => u64::from(ai),
            24 => u64::from(self.byte()?),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
            27 => u64::from_be_bytes(self.take(8)?.try_into().ok()?),
            31 => return Some(None),
            _ => return None,
        }))
    }

    fn text(&mut self, bytes: bool, len: Option<u64>) -> Option<String> {
        let join = |chunk: &[u8]| {
            if bytes {
                chunk.iter().map(|b| format!("{b:02x}")).collect::<String>()
            } else {
                String::from_utf8_lossy(chunk).into_owned()
            }
        };
        match len {
            Some(n) => Some(join(self.take(usize::try_from(n).ok()?)?)),
            None => {
                let mut out = String::new();
                while *self.bytes.get(self.at)? != 0xff {
                    let ib = self.byte()?;
                    // The chunks of an indefinite string are definite strings of the same kind.
                    let n = self.argument(ib & 31)??;
                    out.push_str(&join(self.take(usize::try_from(n).ok()?)?));
                }
                self.at += 1;
                Some(out)
            }
        }
    }

    fn item(&mut self, depth: usize) -> Option<Value> {
        self.values += 1;
        if depth > MAX_DEPTH || self.values > MAX_VALUES {
            return None;
        }
        let ib = self.byte()?;
        let (major, ai) = (ib >> 5, ib & 31);
        if major == 7 {
            return match ai {
                20 => Some(Value::Bool(false)),
                21 => Some(Value::Bool(true)),
                22 | 23 => Some(Value::Null),
                25 => {
                    let h = u16::from_be_bytes(self.take(2)?.try_into().ok()?);
                    Number::from_f64(half(h)).map(Value::Number)
                }
                26 => {
                    let f = f32::from_be_bytes(self.take(4)?.try_into().ok()?);
                    Number::from_f64(f64::from(f)).map(Value::Number)
                }
                27 => {
                    let f = f64::from_be_bytes(self.take(8)?.try_into().ok()?);
                    Number::from_f64(f).map(Value::Number)
                }
                // An unassigned simple value; the break code (31) outside a collection is no value.
                0..=19 => Some(Value::Null),
                24 => {
                    self.byte()?;
                    Some(Value::Null)
                }
                _ => None,
            };
        }
        let arg = self.argument(ai)?;
        match major {
            0 => Some(Value::Number(Number::from(arg?))),
            1 => {
                let n = arg?;
                Some(match i64::try_from(n) {
                    Ok(n) => Value::Number(Number::from(-1 - n)),
                    Err(_) => Value::Null,
                })
            }
            2 | 3 => Some(Value::String(self.text(major == 2, arg)?)),
            4 => {
                let mut out = Vec::new();
                match arg {
                    // At least a byte per element: a count the bytes cannot hold is a lie.
                    Some(n) => {
                        if n > (self.bytes.len() - self.at) as u64 {
                            return None;
                        }
                        for _ in 0..n {
                            out.push(self.item(depth + 1)?);
                        }
                    }
                    None => {
                        while *self.bytes.get(self.at)? != 0xff {
                            out.push(self.item(depth + 1)?);
                        }
                        self.at += 1;
                    }
                }
                Some(Value::Array(out))
            }
            5 => {
                let mut out = Map::new();
                let mut pair = |this: &mut Self| -> Option<()> {
                    let k = match this.item(depth + 1)? {
                        Value::String(s) => s,
                        other => other.to_string(),
                    };
                    let v = this.item(depth + 1)?;
                    out.insert(k, v);
                    Some(())
                };
                match arg {
                    Some(n) => {
                        if n > (self.bytes.len() - self.at) as u64 {
                            return None;
                        }
                        for _ in 0..n {
                            pair(self)?;
                        }
                    }
                    None => {
                        while *self.bytes.get(self.at)? != 0xff {
                            pair(self)?;
                        }
                        self.at += 1;
                    }
                }
                Some(Value::Object(out))
            }
            // A tag: the value it wraps.
            6 => self.item(depth + 1),
            _ => None,
        }
    }
}

/// An IEEE 754 half-precision float.
fn half(h: u16) -> f64 {
    let (sign, exp, frac) = (h >> 15, (h >> 10) & 0x1f, f64::from(h & 0x3ff));
    let v = match exp {
        0 => frac * 2f64.powi(-24),
        31 => {
            if frac == 0.0 {
                f64::INFINITY
            } else {
                f64::NAN
            }
        }
        e => (1.0 + frac / 1024.0) * 2f64.powi(i32::from(e) - 15),
    };
    if sign == 1 {
        -v
    } else {
        v
    }
}
