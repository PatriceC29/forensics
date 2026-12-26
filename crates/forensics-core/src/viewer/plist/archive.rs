//! `NSKeyedArchiver` archives: a property list holding a flat list of objects
//! (`$objects`) that point to each other by `UID`, and the roots (`$top`). The
//! tree here is the object graph laid out as what it archives -- a dictionary
//! as a dictionary, an array, a string, a date, a URL -- and any other class as
//! its fields, named by its class.

use plist::Value;

use super::{convert, Budget, Node, MAX_DEPTH};
use crate::keyed_archive::KeyedArchive;

pub(super) fn is_archive(v: &Value) -> bool {
    crate::keyed_archive::is_archive(v)
}

struct Graph<'a> {
    archive: KeyedArchive<'a>,
}

/// `depth`: where the archive is, when it is a value of another.
pub(super) fn unarchive(v: &Value, depth: usize, budget: &mut Budget) -> Option<Node> {
    let graph = Graph {
        archive: KeyedArchive::new(v)?,
    };
    let mut stack = Vec::new();
    let mut entries: Vec<(String, Node)> = graph
        .archive
        .top()
        .iter()
        .map(|(k, v)| (k.clone(), graph.value(v, depth, &mut stack, budget)))
        .collect();
    // A single root (`root`): the object itself is the tree.
    if entries.len() == 1 && entries[0].0 == "root" {
        return Some(entries.remove(0).1);
    }
    Some(Node::Dict {
        entries,
        class: None,
    })
}

impl Graph<'_> {
    /// What a reference (or an inline value) stands for.
    fn value(&self, v: &Value, depth: usize, stack: &mut Vec<u64>, budget: &mut Budget) -> Node {
        match v {
            Value::Uid(u) => self.object(u.get(), depth, stack, budget),
            // A list of references (`NS.objects`) is read as a list of values.
            Value::Array(a) => Node::Array {
                items: a
                    .iter()
                    .map_while(|x| (!budget.spent).then(|| self.value(x, depth + 1, stack, budget)))
                    .collect(),
                class: None,
            },
            other => convert(other, "", depth, budget),
        }
    }

    fn string(&self, v: &Value) -> Option<String> {
        self.archive.string(Some(v))
    }

    fn object(&self, uid: u64, depth: usize, stack: &mut Vec<u64>, budget: &mut Budget) -> Node {
        let Some(obj) = self.archive.object(uid) else {
            return Node::Null {
                note: Some(format!("object {uid} missing")),
            };
        };
        if depth > MAX_DEPTH {
            budget.cut = true;
            return Node::Null {
                note: Some("…".into()),
            };
        }
        if stack.contains(&uid) {
            return Node::Null {
                note: Some(format!("↺ object {uid}")),
            };
        }
        let Value::Dictionary(d) = obj else {
            return match obj {
                Value::String(s) if s == "$null" => Node::Null { note: None },
                other => convert(other, "", depth, budget),
            };
        };
        let Some(class) = self.archive.class_name(obj) else {
            return convert(obj, "", depth, budget);
        };
        // Every object visited counts, not only the leaves (`convert` counts
        // those): an object several others refer to (no cycle) would otherwise
        // be expanded once per path.
        if !budget.take() {
            return Node::Null {
                note: Some("…".into()),
            };
        }
        stack.push(uid);
        let out = self.class_object(class, d, depth, stack, budget);
        stack.pop();
        out
    }

    fn class_object(
        &self,
        class: &str,
        d: &plist::Dictionary,
        depth: usize,
        stack: &mut Vec<u64>,
        budget: &mut Budget,
    ) -> Node {
        let items = |key: &str, stack: &mut Vec<u64>, budget: &mut Budget| -> Vec<Node> {
            d.get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map_while(|x| (!budget.spent).then(|| self.value(x, depth + 1, stack, budget)))
                .collect()
        };
        match class {
            "NSDictionary" | "NSMutableDictionary" => {
                let keys = items("NS.keys", stack, budget);
                let values = items("NS.objects", stack, budget);
                Node::Dict {
                    entries: keys
                        .into_iter()
                        .zip(values)
                        .map(|(k, v)| (key_text(&k), v))
                        .collect(),
                    class: Some(class.into()),
                }
            }
            "NSArray"
            | "NSMutableArray"
            | "NSSet"
            | "NSMutableSet"
            | "NSOrderedSet"
            | "NSMutableOrderedSet" => Node::Array {
                items: items("NS.objects", stack, budget),
                class: Some(class.into()),
            },
            "NSString" | "NSMutableString" => Node::Str {
                v: d.get("NS.string")
                    .and_then(|s| self.string(s))
                    .map(|s| budget.text(&s))
                    .unwrap_or_default(),
                note: None,
            },
            "NSData" | "NSMutableData" => match d.get("NS.data") {
                Some(v) => convert(v, "", depth + 1, budget),
                None => Node::Null { note: None },
            },
            "NSDate" => match d.get("NS.time").and_then(|t| match t {
                Value::Real(r) => Some(*r),
                Value::Integer(i) => i.as_signed().map(|n| n as f64),
                _ => None,
            }) {
                Some(secs) => crate::util::apple_to_unix(secs)
                    .and_then(crate::dates::text)
                    .map(|d| Node::Date {
                        v: format!("{d} UTC"),
                    })
                    .unwrap_or(Node::Null { note: None }),
                None => Node::Null { note: None },
            },
            "NSURL" => {
                let base = d
                    .get("NS.base")
                    .map(|b| self.value(b, depth + 1, stack, budget));
                let relative = d
                    .get("NS.relative")
                    .and_then(|r| self.string(r))
                    .unwrap_or_default();
                let base = match base {
                    Some(Node::Str { v, .. }) => v,
                    _ => String::new(),
                };
                Node::Str {
                    v: format!("{base}{relative}"),
                    note: Some("URL".into()),
                }
            }
            "NSUUID" => match d
                .get("NS.uuidbytes")
                .and_then(Value::as_data)
                .and_then(|b| <&[u8; 16]>::try_from(b).ok())
            {
                Some(u) => Node::Str {
                    v: crate::util::uuid_upper(u),
                    note: Some("UUID".into()),
                },
                None => Node::Null { note: None },
            },
            // Any other class: its fields.
            other => Node::Dict {
                entries: d
                    .iter()
                    .filter(|(k, _)| !k.starts_with("$class"))
                    .map_while(|(k, v)| {
                        (!budget.spent)
                            .then(|| (k.clone(), self.value(v, depth + 1, stack, budget)))
                    })
                    .collect(),
                class: Some(other.into()),
            },
        }
    }
}

/// A key of an archived dictionary as text.
fn key_text(k: &Node) -> String {
    match k {
        Node::Str { v, .. } | Node::Int { v, .. } | Node::Real { v, .. } => v.clone(),
        Node::Date { v } => v.clone(),
        Node::Bool { v } => v.to_string(),
        _ => "(key)".into(),
    }
}
