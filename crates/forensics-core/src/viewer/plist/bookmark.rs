//! Apple's bookmark data (`book`): what a Finder sidebar item, a recent
//! document or a login item holds instead of a path -- the path as a list of
//! components, the volume it was on (name, UUID, creation date), the file's own
//! creation date, the user who made it. Documented by the `mac_alias` project
//! and by Apple's `CFURLCreateBookmarkData`; every offset is bounded by the
//! bytes actually there.

use std::collections::BTreeMap;

/// A value of a bookmark.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Str(String),
    Data(Vec<u8>),
    Int(i64),
    Real(f64),
    /// Seconds since 2001-01-01.
    Date(f64),
    Bool(bool),
    Array(Vec<Item>),
    Dict(Vec<(Item, Item)>),
    Uuid(String),
    Url(String),
    Null,
}

/// The items of a bookmark, by key.
pub struct Bookmark {
    pub items: BTreeMap<u32, Item>,
}

/// More levels than a bookmark has.
const MAX_DEPTH: usize = 8;
/// More records than a bookmark has.
const MAX_ITEMS: usize = 4096;
/// Items read at most for one bookmark, nested ones included: an array may list
/// the same item many times, or itself, and the depth cap alone would let the
/// work grow as `MAX_ITEMS` to the power `MAX_DEPTH`.
const MAX_VISITS: usize = 20_000;

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

impl Bookmark {
    pub fn parse(data: &[u8]) -> Option<Bookmark> {
        if data.get(..4)? != b"book" {
            return None;
        }
        let header = u32_at(data, 12)? as usize;
        let toc = header.checked_add(u32_at(data, header)? as usize)?;
        // size, magic (0xFFFFFFFE), id, next, count; then (key, offset, reserved).
        let count = (u32_at(data, toc.checked_add(16)?)? as usize).min(MAX_ITEMS);
        let mut items = BTreeMap::new();
        let mut budget = MAX_VISITS;
        for i in 0..count {
            let record = toc.checked_add(20)?.checked_add(i * 12)?;
            let (Some(key), Some(offset)) = (u32_at(data, record), u32_at(data, record + 4)) else {
                break;
            };
            let at = header.checked_add(offset as usize)?;
            if let Some(item) = item(data, header, at, 0, &mut budget) {
                items.insert(key, item);
            }
        }
        (!items.is_empty()).then_some(Bookmark { items })
    }

    fn str(&self, key: u32) -> Option<&str> {
        match self.items.get(&key)? {
            Item::Str(s) | Item::Url(s) => Some(s),
            _ => None,
        }
    }

    /// The file's path, from its components.
    pub fn path(&self) -> Option<String> {
        let Item::Array(parts) = self.items.get(&0x1004)? else {
            return None;
        };
        let names: Vec<&str> = parts
            .iter()
            .filter_map(|p| match p {
                Item::Str(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        Some(format!("/{}", names.join("/")))
    }

    /// What the bookmark says, as `(name, value)`, in the order a reader wants it.
    pub fn describe(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut put = |name: &str, value: Option<String>| {
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                out.push((name.to_string(), v));
            }
        };
        put("path", self.path());
        put("name", self.str(0xf017).map(str::to_string));
        put("volume_name", self.str(0x2010).map(str::to_string));
        put("volume_path", self.str(0x2002).map(str::to_string));
        put("volume_url", self.str(0x2005).map(str::to_string));
        put("volume_uuid", self.str(0x2011).map(str::to_string));
        put("volume_size", self.int(0x2012).map(|n| n.to_string()));
        put("volume_created", self.date(0x2013));
        put("created", self.date(0x1040));
        put("user", self.str(0xc011).map(str::to_string));
        put("uid", self.int(0xc012).map(|n| n.to_string()));
        put("url", self.str(0x1003).map(str::to_string));
        out
    }

    fn int(&self, key: u32) -> Option<i64> {
        match self.items.get(&key)? {
            Item::Int(i) => Some(*i),
            _ => None,
        }
    }

    fn date(&self, key: u32) -> Option<String> {
        match self.items.get(&key)? {
            Item::Date(s) if s.is_finite() && *s > 0.0 => {
                crate::dates::text(crate::util::apple_to_unix(*s)?)
            }
            _ => None,
        }
    }
}

/// The item at `at` (an absolute offset): its length, its type, its payload.
fn item(d: &[u8], header: usize, at: usize, depth: usize, budget: &mut usize) -> Option<Item> {
    if depth > MAX_DEPTH || *budget == 0 {
        return None;
    }
    *budget -= 1;
    let len = u32_at(d, at)? as usize;
    let kind = u32_at(d, at.checked_add(4)?)?;
    let start = at.checked_add(8)?;
    let payload = d.get(start..start.checked_add(len)?)?;
    let sub = (kind & 0xff) as u8;
    Some(match kind & 0xffff_ff00 {
        0x0100 => Item::Str(String::from_utf8_lossy(payload).into_owned()),
        0x0200 => Item::Data(payload.to_vec()),
        0x0300 => match (sub, payload.len()) {
            (1, 1) => Item::Int(i64::from(payload[0] as i8)),
            (2, 2) => Item::Int(i64::from(i16::from_le_bytes(payload.try_into().ok()?))),
            (3, 4) => Item::Int(i64::from(i32::from_le_bytes(payload.try_into().ok()?))),
            (4, 8) => Item::Int(i64::from_le_bytes(payload.try_into().ok()?)),
            (5, 4) => Item::Real(f64::from(f32::from_le_bytes(payload.try_into().ok()?))),
            (6, 8) => Item::Real(f64::from_le_bytes(payload.try_into().ok()?)),
            _ => Item::Data(payload.to_vec()),
        },
        // A date is stored big-endian.
        0x0400 => Item::Date(f64::from_be_bytes(payload.get(..8)?.try_into().ok()?)),
        0x0500 => Item::Bool(sub == 1),
        0x0600 => Item::Array(
            payload
                .chunks_exact(4)
                .take(MAX_ITEMS)
                .filter_map(|c| {
                    let off = u32::from_le_bytes(c.try_into().ok()?) as usize;
                    item(d, header, header.checked_add(off)?, depth + 1, budget)
                })
                .collect(),
        ),
        0x0700 => Item::Dict(
            payload
                .chunks_exact(8)
                .take(MAX_ITEMS)
                .filter_map(|c| {
                    let k = u32::from_le_bytes(c[..4].try_into().ok()?) as usize;
                    let v = u32::from_le_bytes(c[4..].try_into().ok()?) as usize;
                    Some((
                        item(d, header, header.checked_add(k)?, depth + 1, budget)?,
                        item(d, header, header.checked_add(v)?, depth + 1, budget)?,
                    ))
                })
                .collect(),
        ),
        0x0800 if payload.len() == 16 => Item::Uuid(uuid(payload)),
        0x0900 => Item::Url(String::from_utf8_lossy(payload).into_owned()),
        0x0a00 => Item::Null,
        _ => Item::Data(payload.to_vec()),
    })
}

fn uuid(b: &[u8]) -> String {
    match b.try_into() {
        Ok(b) => crate::util::uuid_upper(b),
        Err(_) => b.iter().map(|x| format!("{x:02X}")).collect(),
    }
}
