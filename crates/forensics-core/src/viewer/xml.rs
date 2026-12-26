//! A small XML tree for the viewers that read XML formats (office
//! documents): elements by local name (prefixes dropped), attributes,
//! text with entities resolved. Bounded: a document larger than
//! [`MAX_XML`] or with more than [`MAX_NODES`] nodes is refused.

use quick_xml::events::{BytesRef, Event};

use crate::error::ForensicsError;

/// An XML part read at most.
pub(crate) const MAX_XML: usize = 64 << 20;
/// Nodes at most in one tree.
const MAX_NODES: usize = 4_000_000;
/// Element nesting at most.
const MAX_DEPTH: usize = 512;

#[derive(Debug, Default)]
pub(crate) struct El {
    /// Local name (`w:p` -> `p`).
    pub name: String,
    /// `(qualified name, value)` -- `w:val`, `r:id`, `id`.
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

#[derive(Debug)]
pub(crate) enum Node {
    El(El),
    Text(String),
}

impl El {
    /// The value of the attribute whose local name is `local` (`val` for
    /// `w:val`), an unprefixed one first.
    pub fn attr(&self, local: &str) -> Option<&str> {
        let local_of = |q: &str| q.rsplit(':').next().unwrap_or(q).to_string();
        self.attrs
            .iter()
            .find(|(k, _)| k == local)
            .or_else(|| self.attrs.iter().find(|(k, _)| local_of(k) == local))
            .map(|(_, v)| v.as_str())
    }

    /// A relationship id (`r:id`): a *prefixed* `id`, never an element's
    /// own plain `id` (a slide's `<p:sldId id="256" r:id="rId4"/>`).
    pub fn rel_id(&self) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.ends_with(":id"))
            .map(|(_, v)| v.as_str())
    }

    pub fn elements(&self) -> impl Iterator<Item = &El> {
        self.children.iter().filter_map(|n| match n {
            Node::El(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    pub fn child(&self, local: &str) -> Option<&El> {
        self.elements().find(|e| e.name == local)
    }

    pub fn children_named<'a>(&'a self, local: &'a str) -> impl Iterator<Item = &'a El> {
        self.elements().filter(move |e| e.name == local)
    }

    /// The first element named `local` at any depth below.
    pub fn find(&self, local: &str) -> Option<&El> {
        for e in self.elements() {
            if e.name == local {
                return Some(e);
            }
            if let Some(f) = e.find(local) {
                return Some(f);
            }
        }
        None
    }

    /// Every element named `local` below, in document order (not inside
    /// one another).
    pub fn find_all<'a>(&'a self, local: &str, out: &mut Vec<&'a El>) {
        for e in self.elements() {
            if e.name == local {
                out.push(e);
            } else {
                e.find_all(local, out);
            }
        }
    }

    /// All the text below, concatenated.
    pub fn text(&self) -> String {
        let mut s = String::new();
        self.collect_text(&mut s);
        s
    }

    fn collect_text(&self, out: &mut String) {
        for n in &self.children {
            match n {
                Node::Text(t) => out.push_str(t),
                Node::El(e) => e.collect_text(out),
            }
        }
    }
}

/// The tree of `bytes` (its root element).
pub(crate) fn parse(bytes: &[u8]) -> Result<El, ForensicsError> {
    let err = |m: String| ForensicsError::Viewer(format!("XML : {m}"));
    if bytes.len() > MAX_XML {
        return Err(err("partie trop grande".into()));
    }
    let mut reader = quick_xml::Reader::from_reader(bytes);
    reader.config_mut().check_end_names = false;
    let mut stack: Vec<El> = vec![El::default()];
    let mut nodes = 0usize;
    let mut buf = Vec::new();
    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|e| err(e.to_string()))?;
        nodes += 1;
        if nodes > MAX_NODES {
            return Err(err("trop d'éléments".into()));
        }
        match event {
            Event::Start(e) => {
                if stack.len() > MAX_DEPTH {
                    return Err(err("imbrication trop profonde".into()));
                }
                stack.push(element(&e));
            }
            Event::Empty(e) => {
                let el = element(&e);
                if let Some(top) = stack.last_mut() {
                    top.children.push(Node::El(el));
                }
            }
            Event::End(_) => {
                if stack.len() > 1 {
                    let done = stack.pop().unwrap_or_default();
                    if let Some(top) = stack.last_mut() {
                        top.children.push(Node::El(done));
                    }
                }
            }
            Event::Text(t) => push_text(&mut stack, &t.decode().unwrap_or_default()),
            Event::CData(t) => push_text(&mut stack, &String::from_utf8_lossy(&t)),
            Event::GeneralRef(r) => push_text(&mut stack, &resolve_ref(&r)),
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    // Unclosed elements (a damaged part): folded into their parents.
    while stack.len() > 1 {
        let done = stack.pop().unwrap_or_default();
        if let Some(top) = stack.last_mut() {
            top.children.push(Node::El(done));
        }
    }
    let root = stack.pop().unwrap_or_default();
    root.children
        .into_iter()
        .find_map(|n| match n {
            Node::El(e) => Some(e),
            Node::Text(_) => None,
        })
        .ok_or_else(|| err("aucun élément".into()))
}

fn element(e: &quick_xml::events::BytesStart) -> El {
    El {
        name: String::from_utf8_lossy(e.local_name().as_ref()).into_owned(),
        attrs: e
            .attributes()
            .flatten()
            .map(|a| {
                (
                    String::from_utf8_lossy(a.key.as_ref()).into_owned(),
                    a.normalized_value(quick_xml::XmlVersion::default())
                        .map(|v| v.into_owned())
                        .unwrap_or_else(|_| String::from_utf8_lossy(&a.value).into_owned()),
                )
            })
            .collect(),
        children: Vec::new(),
    }
}

fn push_text(stack: &mut [El], text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(top) = stack.last_mut() {
        if let Some(Node::Text(prev)) = top.children.last_mut() {
            prev.push_str(text);
        } else {
            top.children.push(Node::Text(text.to_string()));
        }
    }
}

/// An entity reference's text: a character reference, one of XML's five
/// predefined entities, else the reference as written.
pub(crate) fn resolve_ref(r: &BytesRef) -> String {
    if let Ok(Some(c)) = r.resolve_char_ref() {
        return c.to_string();
    }
    match r.decode().unwrap_or_default().as_ref() {
        "amp" => "&".into(),
        "lt" => "<".into(),
        "gt" => ">".into(),
        "quot" => "\"".into(),
        "apos" => "'".into(),
        other => format!("&{other};"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tree_with_entities_and_prefixes() {
        let root = parse(
            br#"<?xml version="1.0"?><w:doc xmlns:w="x"><w:p w:val="a&amp;b"><w:t>Fish &amp; chips &#233;</w:t></w:p><w:br/></w:doc>"#,
        )
        .unwrap();
        assert_eq!(root.name, "doc");
        let p = root.child("p").unwrap();
        assert_eq!(p.attr("val"), Some("a&b"));
        assert_eq!(p.text(), "Fish & chips é");
        assert!(root.child("br").is_some());
    }

    #[test]
    fn damaged_xml_is_an_error_or_a_partial_tree() {
        assert!(parse(b"").is_err());
        let root = parse(b"<a><b>text").unwrap();
        assert_eq!(root.text(), "text");
    }
}
