//! SpiderMonkey's structured clone, as Firefox stores a JavaScript value in
//! IndexedDB (`storage/default/<origin>/idb/<hash>.sqlite`, a value too big for
//! the row being a file of `<hash>.files/` in Snappy's framing format): enough of
//! it to read the plain data of a web application -- objects, arrays, maps, sets,
//! strings, numbers, booleans, dates. A kind this does not know (a typed array, a
//! `Blob`, a `BigInt`...) makes the value unreadable: the others are.
//!
//! The stream is a sequence of 64-bit little-endian words: the **high 32 bits are a
//! tag, the low 32 bits its datum**; a word whose high half is below `0xFFF00000`
//! is a double as it is. A string is `datum = length | 1 << 31 (Latin-1)`, then its
//! characters, padded to 8 bytes; an object or an array is its tag, then
//! `key, value` pairs up to an end-of-keys word (an array's keys are
//! integers). Format: SpiderMonkey's `vm/StructuredClone.cpp` (described, not
//! copied).
//!
//! The bytes are untrusted: nesting, the number of values and every length are
//! bounded, a back reference is not followed (it reads as `null`), and nothing is
//! sized by what the stream announces.

use super::Value;

/// Nesting allowed.
const MAX_DEPTH: usize = 64;
/// Values read of one stream at most.
const MAX_VALUES: usize = 2_000_000;
/// Elements an array may announce (a sparse one is not allocated whole).
const MAX_ARRAY: usize = 1 << 20;
/// What a value may expand to when it was compressed.
pub const MAX_INFLATED: usize = 512 << 20;

const FLOAT_MAX: u32 = 0xFFF0_0000;
const HEADER: u32 = 0xFFF1_0000;
const NULL: u32 = 0xFFFF_0000;
const UNDEFINED: u32 = 0xFFFF_0001;
const BOOLEAN: u32 = 0xFFFF_0002;
const INT32: u32 = 0xFFFF_0003;
const STRING: u32 = 0xFFFF_0004;
const DATE: u32 = 0xFFFF_0005;
const ARRAY: u32 = 0xFFFF_0007;
const OBJECT: u32 = 0xFFFF_0008;
const BACK_REFERENCE: u32 = 0xFFFF_000D;
const MAP: u32 = 0xFFFF_0011;
const SET: u32 = 0xFFFF_0012;
const END_OF_KEYS: u32 = 0xFFFF_0013;

/// Snappy's framing format (`FF 06 00 00 sNaPpY`, then chunks), or a raw
/// Snappy block as Firefox keeps a small value in its row.
pub fn unsnappy(bytes: &[u8]) -> Option<Vec<u8>> {
    const STREAM: &[u8] = b"\xff\x06\x00\x00sNaPpY";
    if !bytes.starts_with(STREAM) {
        return crate::util::snappy(bytes, MAX_INFLATED);
    }
    let mut out = Vec::new();
    let mut at = STREAM.len();
    while at < bytes.len() {
        let kind = *bytes.get(at)?;
        let len = u32::from_le_bytes([
            *bytes.get(at + 1)?,
            *bytes.get(at + 2)?,
            *bytes.get(at + 3)?,
            0,
        ]) as usize;
        let body = bytes.get(at + 4..at.checked_add(4)?.checked_add(len)?)?;
        at += 4 + len;
        match kind {
            // Compressed, then uncompressed data: a 4-byte checksum first.
            0x00 => {
                let block = crate::util::snappy(
                    body.get(4..)?,
                    MAX_INFLATED - out.len().min(MAX_INFLATED),
                )?;
                out.extend_from_slice(&block);
            }
            0x01 => out.extend_from_slice(body.get(4..)?),
            // The stream identifier again, and the chunks that may be skipped.
            0x80..=0xff => {}
            _ => return None,
        }
        if out.len() > MAX_INFLATED {
            return None;
        }
    }
    Some(out)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    values: usize,
}

/// A word: its tag and its datum.
type Word = (u32, u32);

impl Reader<'_> {
    fn word(&mut self) -> Option<Word> {
        let w = self.b.get(self.at..self.at.checked_add(8)?)?;
        self.at += 8;
        Some((
            u32::from_le_bytes([w[4], w[5], w[6], w[7]]),
            u32::from_le_bytes([w[0], w[1], w[2], w[3]]),
        ))
    }

    /// The double a word is, when it is one.
    fn double(&mut self, tag: u32, datum: u32) -> f64 {
        f64::from_bits(((tag as u64) << 32) | datum as u64)
    }

    fn string(&mut self, datum: u32) -> Option<String> {
        let latin1 = datum & 0x8000_0000 != 0;
        let n = (datum & 0x7fff_ffff) as usize;
        let size = if latin1 { n } else { n.checked_mul(2)? };
        let bytes = self.b.get(self.at..self.at.checked_add(size)?)?;
        self.at = self.at.checked_add(size.checked_add(7)? & !7)?;
        Some(if latin1 {
            bytes.iter().map(|&c| c as char).collect()
        } else {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        })
    }

    /// A key: a string, or an integer (an array's index).
    fn key(&mut self, (tag, datum): Word) -> Option<String> {
        match tag {
            STRING => self.string(datum),
            INT32 => Some((datum as i32).to_string()),
            t if t < FLOAT_MAX => Some(self.double(t, datum).to_string()),
            _ => None,
        }
    }

    fn value(&mut self, word: Word, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.values += 1;
        if self.values > MAX_VALUES {
            return None;
        }
        let (tag, datum) = word;
        if tag < FLOAT_MAX {
            return Some(Value::Double(self.double(tag, datum)));
        }
        Some(match tag {
            NULL => Value::Null,
            UNDEFINED => Value::Undefined,
            BOOLEAN => Value::Bool(datum != 0),
            INT32 => Value::Int(datum as i32 as i64),
            STRING => Value::String(self.string(datum)?),
            DATE => {
                let (t, d) = self.word()?;
                Value::Date(self.double(t, d))
            }
            // An object already read: not followed.
            BACK_REFERENCE => Value::Null,
            OBJECT | MAP => {
                let mut entries = Vec::new();
                loop {
                    let k = self.word()?;
                    if k.0 == END_OF_KEYS {
                        break;
                    }
                    let name = self.key(k)?;
                    let v = self.word()?;
                    entries.push((name, self.value(v, depth + 1)?));
                    if entries.len() > MAX_VALUES {
                        return None;
                    }
                }
                Value::Object(entries)
            }
            SET => {
                let mut items = Vec::new();
                loop {
                    let v = self.word()?;
                    if v.0 == END_OF_KEYS {
                        break;
                    }
                    items.push(self.value(v, depth + 1)?);
                    if items.len() > MAX_VALUES {
                        return None;
                    }
                }
                Value::Array(items)
            }
            ARRAY => {
                // The length is announced, never trusted: the elements arrive
                // with their index, in order.
                let announced = (datum as usize).min(MAX_ARRAY);
                let mut items: Vec<Value> = Vec::new();
                loop {
                    let k = self.word()?;
                    if k.0 == END_OF_KEYS {
                        break;
                    }
                    let index = self.key(k)?.parse::<usize>().ok();
                    let v = self.word()?;
                    let value = self.value(v, depth + 1)?;
                    match index {
                        Some(i) if i < announced => {
                            if items.len() <= i {
                                // The holes made are values too: counted in the
                                // same budget (a thousand arrays of one element
                                // at index 1 048 575 would be a billion).
                                self.values += i + 1 - items.len();
                                if self.values > MAX_VALUES {
                                    return None;
                                }
                                items.resize(i + 1, Value::Undefined);
                            }
                            items[i] = value;
                        }
                        // A property that is not an element of the array.
                        _ => {}
                    }
                }
                Value::Array(items)
            }
            _ => return None,
        })
    }
}

/// The value a structured clone holds; `None` when it is not one or holds a kind
/// this does not read.
pub fn parse(bytes: &[u8]) -> Option<Value> {
    let mut r = Reader {
        b: bytes,
        at: 0,
        values: 0,
    };
    let head = r.word()?;
    if head.0 != HEADER {
        return None;
    }
    let first = r.word()?;
    r.value(first, 0)
}

#[cfg(test)]
mod tests;
