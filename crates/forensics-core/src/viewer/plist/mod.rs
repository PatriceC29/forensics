//! Property lists (`.plist`, `.mobileconfig`, a keychain's or a preference's
//! XML or binary `bplist00` file...) in the file viewer: the whole tree, every
//! value decoded -- dates as dates, the data that is itself a property list or
//! an `NSKeyedArchiver` archive or an Apple bookmark opened in place, an
//! `NSKeyedArchiver` object graph laid out as the objects it archives.
//!
//! Read with the `plist` crate (never the platform's decoder); the file is read
//! at most [`MAX_FILE`] long and the tree is cut at [`MAX_NODES`] nodes,
//! [`MAX_DEPTH`] levels and [`MAX_TEXT`] characters a string, saying so.

mod archive;
mod bookmark;

use std::sync::Arc;

use plist::Value;
use serde::Serialize;

use super::{ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

pub(crate) use bookmark::Bookmark;

/// A file read at most this big.
const MAX_FILE: u64 = 64 * 1024 * 1024;
/// Nodes in the tree shown.
const MAX_NODES: usize = 200_000;
/// Levels of nesting shown, those of the property lists kept in values with them.
const MAX_DEPTH: usize = 48;
/// Bytes of the property lists kept in values that are decoded: one in another each hold their copy.
const MAX_UNPACKED: usize = 256 << 20;
/// Characters of a string shown.
const MAX_TEXT: usize = 8192;
/// Bytes of the values of a property list written whole ([`inside`]).
const MAX_WHOLE: usize = 4 << 20;
/// Bytes of a data value shown as hexadecimal.
const MAX_HEX: usize = 96;

/// A value of the tree, for the view to lay out.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Node {
    Dict {
        entries: Vec<(String, Node)>,
        /// The class of the archived object (`NSDictionary`), when it is one.
        #[serde(skip_serializing_if = "Option::is_none")]
        class: Option<String>,
    },
    Array {
        items: Vec<Node>,
        #[serde(skip_serializing_if = "Option::is_none")]
        class: Option<String>,
    },
    Str {
        v: String,
        /// How the value reads once decoded (a date, a size...).
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Int {
        v: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Real {
        v: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Bool {
        v: bool,
    },
    Date {
        v: String,
    },
    Data {
        len: usize,
        hex: String,
        /// The bytes as text, when they are.
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        /// What they are: `property list`, `bookmark`, `PNG image`...
        #[serde(skip_serializing_if = "Option::is_none")]
        what: Option<String>,
        /// What they decode to.
        #[serde(skip_serializing_if = "Option::is_none")]
        decoded: Option<Box<Node>>,
    },
    Uid {
        v: u64,
    },
    /// A value the archive points to that is `$null`, a cycle, or cut.
    Null {
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
}

impl Node {
    /// The text a search can find in the tree: keys, strings, dates, numbers.
    pub(crate) fn words(&self, out: &mut Vec<String>, depth: usize) {
        if depth > MAX_DEPTH || out.len() > MAX_NODES {
            return;
        }
        match self {
            Node::Dict { entries, .. } => {
                for (k, v) in entries {
                    out.push(k.clone());
                    v.words(out, depth + 1);
                }
            }
            Node::Array { items, .. } => {
                for i in items {
                    i.words(out, depth + 1);
                }
            }
            Node::Str { v, .. } | Node::Int { v, .. } | Node::Real { v, .. } | Node::Date { v } => {
                out.push(v.clone())
            }
            Node::Data { text, decoded, .. } => {
                if let Some(t) = text {
                    out.push(t.clone());
                }
                if let Some(d) = decoded {
                    d.words(out, depth + 1);
                }
            }
            _ => {}
        }
    }
}

/// What a property list kept in a value says (see [`inside`]).
#[derive(Debug, PartialEq)]
pub(crate) enum Inside {
    /// It only wraps a text.
    Text(String),
    Tree(serde_json::Value),
}

/// The property list `bytes` are (an archive as what it archives), where the tree is not shown: the text it wraps,
/// or what it holds as JSON, whole up to [`MAX_WHOLE`] bytes. `None` when they are not one.
pub(crate) fn inside(bytes: &[u8]) -> Option<Inside> {
    if bytes.len() > MAX_WHOLE || !bytes.starts_with(b"bplist0") && !xml_plist(bytes) {
        return None;
    }
    let value = crate::util::plist_value(bytes).ok()?;
    let mut budget = Budget {
        whole: Some(MAX_WHOLE),
        ..Budget::default()
    };
    Some(match tree_of(&value, 0, &mut budget) {
        // Bytes written as digits are no text.
        Node::Str { v, note: None } => Inside::Text(v),
        Node::Data {
            text: Some(v),
            decoded: None,
            ..
        } => Inside::Text(v),
        tree => Inside::Tree(tree.into()),
    })
}

impl From<Node> for serde_json::Value {
    fn from(node: Node) -> Self {
        match node {
            Node::Dict { entries, .. } => {
                let mut map = serde_json::Map::new();
                for (k, v) in entries {
                    // An archive's keys may read the same (`(key)`: one that is no text).
                    let k = match map.contains_key(&k) {
                        true => format!("{k} [{}]", map.len()),
                        false => k,
                    };
                    map.insert(k, v.into());
                }
                Self::Object(map)
            }
            Node::Array { items, .. } => items.into_iter().map(Self::from).collect(),
            Node::Int { v, .. } | Node::Real { v, .. } => {
                v.parse().map(Self::Number).unwrap_or(Self::String(v))
            }
            Node::Bool { v } => v.into(),
            Node::Data {
                decoded: Some(d), ..
            } => (*d).into(),
            Node::Str { v, .. }
            | Node::Date { v }
            | Node::Data { text: Some(v), .. }
            | Node::Data { hex: v, .. } => v.into(),
            Node::Uid { v } => v.into(),
            // A cycle, an object that is not there, what was cut: not the evidence's own null.
            Node::Null { note: Some(note) } => format!("({note})").into(),
            Node::Null { note: None } => Self::Null,
        }
    }
}

/// What of a tree is still to be laid out, and how it was cut.
#[derive(Default)]
pub(super) struct Budget {
    nodes: usize,
    /// Bytes of the property lists found in values and decoded.
    unpacked: usize,
    /// Something was left out.
    pub(super) cut: bool,
    /// Nothing more is taken.
    pub(super) spent: bool,
    /// Texts and data values are written whole ([`MAX_TEXT`] and [`MAX_HEX`] of each otherwise), as long as this
    /// many bytes of them are left: an object an archive points to a thousand times is written a thousand times.
    whole: Option<usize>,
}

impl Budget {
    fn end(&mut self) -> bool {
        (self.cut, self.spent) = (true, true);
        false
    }

    fn take(&mut self) -> bool {
        self.nodes += 1;
        !self.spent && (self.nodes <= MAX_NODES || self.end())
    }

    /// Room for `len` bytes of a value written whole.
    fn room(&mut self, len: usize) -> bool {
        match self.whole.map(|left| left.checked_sub(len)) {
            Some(None) => self.end(),
            Some(left) => {
                self.whole = left;
                !self.spent
            }
            None => false,
        }
    }

    pub(super) fn text(&mut self, s: &str) -> String {
        match self.room(s.len()) {
            true => s.to_string(),
            false => text_of(s),
        }
    }
}

fn text_of(s: &str) -> String {
    if s.chars().count() > MAX_TEXT {
        let cut: String = s.chars().take(MAX_TEXT).collect();
        format!("{cut}…")
    } else {
        s.to_string()
    }
}

pub struct PlistViewer;

/// Whether `head` is an XML property list: a declaration or the `plist` element
/// first, and the `<plist` element in the first 4 KiB.
fn xml_plist(head: &[u8]) -> bool {
    let text = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let start = text
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    (text[start..].starts_with(b"<?xml") || text[start..].starts_with(b"<plist"))
        && head.windows(6).take(4096).any(|w| w == b"<plist")
}

impl ViewerProvider for PlistViewer {
    fn name(&self) -> &'static str {
        "plist"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        head.starts_with(b"bplist0") || xml_plist(head)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let bytes = source.read_range(0..source.len().min(MAX_FILE))?;
        let binary = bytes.starts_with(b"bplist0");
        let Ok(value) = crate::util::plist_value(&bytes) else {
            // Not one after all (or damaged): the text viewer shows it.
            return Ok(None);
        };
        let mut budget = Budget::default();
        let archived = archive::is_archive(&value);
        let root = tree_of(&value, 0, &mut budget);
        let mut notes = Vec::new();
        if budget.cut || source.len() > MAX_FILE {
            notes.push(ViewerNote::Truncated);
        }
        Ok(Some(ViewerOutput::content(
            "plist",
            ViewerContent::Plist {
                format: if binary { "binary" } else { "xml" },
                archived,
                nodes: budget.nodes.min(MAX_NODES),
                root,
            },
            0,
            1,
            notes,
        )))
    }
}

/// A plist value as a node; `key` is the name it has in its dictionary (it tells
/// what a number may be).
pub(super) fn convert(v: &Value, key: &str, depth: usize, budget: &mut Budget) -> Node {
    if depth > MAX_DEPTH || !budget.take() {
        budget.cut = true;
        return Node::Null {
            note: Some("…".into()),
        };
    }
    match v {
        Value::Dictionary(d) => Node::Dict {
            entries: d
                .iter()
                .map_while(|(k, v)| {
                    let k = (!budget.spent).then(|| budget.text(k))?;
                    let v = convert(v, &k, depth + 1, budget);
                    Some((k, v))
                })
                .collect(),
            class: None,
        },
        Value::Array(a) => Node::Array {
            items: a
                .iter()
                .map_while(|v| (!budget.spent).then(|| convert(v, key, depth + 1, budget)))
                .collect(),
            class: None,
        },
        Value::String(s) => Node::Str {
            v: budget.text(s),
            note: None,
        },
        Value::Integer(i) => {
            let n = i
                .as_signed()
                .map(i128::from)
                .or_else(|| i.as_unsigned().map(i128::from));
            Node::Int {
                v: i.to_string(),
                note: n.and_then(|n| number_note(n as f64, key, true)),
            }
        }
        Value::Real(r) => Node::Real {
            v: r.to_string(),
            note: number_note(*r, key, false),
        },
        Value::Boolean(b) => Node::Bool { v: *b },
        Value::Date(d) => Node::Date { v: date_text(*d) },
        Value::Data(bytes) => data_node(bytes, depth, budget),
        Value::Uid(u) => Node::Uid { v: u.get() },
        _ => Node::Null { note: None },
    }
}

/// From the date's RFC 3339 form, never through a `SystemTime`: Windows' stops at 1601, and
/// Apple's "no date" is the year 1 (`vendor/plist/NOTICE.md`).
fn date_text(d: plist::Date) -> String {
    crate::dates::utc(&d.to_xml_format())
        .map(|d| format!("{d} UTC"))
        .unwrap_or_default()
}

/// What a number may be when its name says it is a time: Apple's seconds
/// (since 2001), Unix seconds or milliseconds.
fn number_note(n: f64, key: &str, integer: bool) -> Option<String> {
    let k = key.to_lowercase();
    let timey = [
        "date",
        "time",
        "stamp",
        "last",
        "added",
        "created",
        "modified",
        "seen",
        "connected",
    ]
    .iter()
    .any(|w| k.contains(w));
    // A real with a fraction between 2010 and 2035 in Apple's time is one even unnamed.
    let apple_real = !integer && (3.0e8..1.1e9).contains(&n) && n.fract() != 0.0;
    if !(timey || apple_real) || !n.is_finite() {
        return None;
    }
    let show = |secs: f64, what: &str| {
        let secs = secs as i64;
        // From 2000 to 2039.
        (946_684_800..2_208_988_800)
            .contains(&secs)
            .then(|| crate::dates::text(secs))
            .flatten()
            .map(|d| format!("{what}: {d} UTC"))
    };
    if (1.0e8..1.1e9).contains(&n) {
        show(n + crate::util::APPLE_EPOCH as f64, "Apple time")
    } else if (1.1e9..2.2e9).contains(&n) {
        show(n, "Unix time")
    } else if (1.1e12..2.2e12).contains(&n) {
        show(n / 1000.0, "Unix time (ms)")
    } else {
        None
    }
}

/// A data value: its bytes, and what it is when it is something known.
/// A property list as a tree: an archive laid out as the objects it archives,
/// anything else as it is.
fn tree_of(v: &Value, depth: usize, budget: &mut Budget) -> Node {
    if archive::is_archive(v) {
        if let Some(root) = archive::unarchive(v, depth, budget) {
            return root;
        }
    }
    convert(v, "", depth, budget)
}

fn data_node(bytes: &[u8], depth: usize, budget: &mut Budget) -> Node {
    let mut what = None;
    let mut decoded = None;
    if (bytes.starts_with(b"bplist0")
        || (bytes.starts_with(b"<?xml") && bytes.windows(6).take(2048).any(|w| w == b"<plist")))
        && depth <= MAX_DEPTH
        && budget.unpacked.saturating_add(bytes.len()) <= MAX_UNPACKED
    {
        budget.unpacked += bytes.len();
        if let Ok(inner) = crate::util::plist_value(bytes) {
            what = Some("property list".to_string());
            if archive::is_archive(&inner) {
                what = Some("NSKeyedArchiver archive".to_string());
            }
            decoded = Some(Box::new(tree_of(&inner, depth + 1, budget)));
        }
    } else if let Some(b) = Bookmark::parse(bytes) {
        what = Some("bookmark".to_string());
        decoded = Some(Box::new(Node::Dict {
            entries: b
                .describe()
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        Node::Str {
                            v: text_of(&v),
                            note: None,
                        },
                    )
                })
                .collect(),
            class: None,
        }));
    } else if let Some(kind) = magic(bytes) {
        what = Some(kind.to_string());
    }
    let text = (what.is_none() && !bytes.is_empty())
        .then(|| printable(bytes))
        .flatten()
        .map(|s| budget.text(s));
    // Written whole, the digits only of what nothing else says.
    let hex = match budget.whole.is_some() {
        true if decoded.is_some() || text.is_some() => String::new(),
        true if budget.room(2 * bytes.len()) => crate::crypto::x509::hex(bytes),
        true => format!("({} bytes)", bytes.len()),
        false => {
            let shown = bytes.iter().take(MAX_HEX).map(|b| format!("{b:02x}"));
            let shown = shown.collect::<Vec<_>>().join(" ");
            match bytes.len() > MAX_HEX {
                true => format!("{shown} …"),
                false => shown,
            }
        }
    };
    Node::Data {
        len: bytes.len(),
        hex,
        text,
        what,
        decoded,
    }
}

/// The bytes as text, when they are UTF-8 and nearly all printable.
fn printable(bytes: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(bytes).ok()?;
    let bad = s
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    (bad == 0).then_some(s)
}

/// A well-known file type by its first bytes.
fn magic(b: &[u8]) -> Option<&'static str> {
    Some(match b {
        [0x89, b'P', b'N', b'G', ..] => "PNG image",
        [0xFF, 0xD8, 0xFF, ..] => "JPEG image",
        [b'G', b'I', b'F', b'8', ..] => "GIF image",
        [b'I', b'I', 0x2A, 0, ..] | [b'M', b'M', 0, 0x2A, ..] => "TIFF image",
        [b'%', b'P', b'D', b'F', ..] => "PDF document",
        [0x1F, 0x8B, ..] => "gzip data",
        [b'P', b'K', 3, 4, ..] => "ZIP archive",
        [b'a', b'l', b'i', b's', ..] => "alias",
        [0x30, 0x82, ..] => "DER (certificate or key)",
        _ => return None,
    })
}

#[cfg(test)]
pub(crate) mod tests;
