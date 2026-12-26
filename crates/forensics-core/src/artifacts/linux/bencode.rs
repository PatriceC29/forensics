//! Bencode (BitTorrent's, Transmission's resume files): integers, byte strings,
//! lists and dictionaries. Read from untrusted bytes: nesting is capped and
//! every length is checked against the bytes left.

use std::collections::BTreeMap;

const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(BTreeMap<Vec<u8>, Value>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(d) => d.get(key.as_bytes()),
            _ => None,
        }
    }

    pub fn int(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn bytes(&self, key: &str) -> Option<&[u8]> {
        match self.get(key)? {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn text(&self, key: &str) -> Option<String> {
        self.bytes(key)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .filter(|s| !s.is_empty())
    }

    pub fn list(&self, key: &str) -> &[Value] {
        match self.get(key) {
            Some(Value::List(l)) => l,
            _ => &[],
        }
    }
}

/// A bencoded document, and where the value of its top-level `info` key lies in
/// the bytes (a torrent's identity is the SHA-1 of exactly those).
pub(super) fn parse(b: &[u8]) -> Option<(Value, Option<(usize, usize)>)> {
    let mut info = None;
    let (v, _) = value(b, 0, 0, &mut info)?;
    Some((v, info))
}

fn value(
    b: &[u8],
    at: usize,
    depth: usize,
    info: &mut Option<(usize, usize)>,
) -> Option<(Value, usize)> {
    if depth > MAX_DEPTH {
        return None;
    }
    match *b.get(at)? {
        b'i' => {
            let end = at + 1 + b[at + 1..].iter().position(|&c| c == b'e')?;
            let n = std::str::from_utf8(&b[at + 1..end]).ok()?.parse().ok()?;
            Some((Value::Int(n), end + 1))
        }
        b'l' => {
            let mut at = at + 1;
            let mut out = Vec::new();
            while *b.get(at)? != b'e' {
                let (v, next) = value(b, at, depth + 1, &mut None)?;
                out.push(v);
                at = next;
            }
            Some((Value::List(out), at + 1))
        }
        b'd' => {
            let mut at = at + 1;
            let mut out = BTreeMap::new();
            while *b.get(at)? != b'e' {
                let (k, next) = string(b, at)?;
                let start = next;
                let (v, next) = value(b, start, depth + 1, &mut None)?;
                if depth == 0 && k == b"info" {
                    *info = Some((start, next));
                }
                out.insert(k, v);
                at = next;
            }
            Some((Value::Dict(out), at + 1))
        }
        b'0'..=b'9' => string(b, at).map(|(s, next)| (Value::Bytes(s), next)),
        _ => None,
    }
}

fn string(b: &[u8], at: usize) -> Option<(Vec<u8>, usize)> {
    let colon = at + b.get(at..)?.iter().position(|&c| c == b':')?;
    let n: usize = std::str::from_utf8(&b[at..colon]).ok()?.parse().ok()?;
    let start = colon + 1;
    let end = start.checked_add(n)?;
    Some((b.get(start..end)?.to_vec(), end))
}
