//! Windows event logs (`.evtx`): the binary XML Windows has written events in
//! since Vista, read from the file's own structures -- never through the
//! platform's event API, which would resolve message DLLs of the *examiner's*
//! machine and could write to the evidence's logs. Layout: libyal/libevtx,
//! "Windows XML Event Log (EVTX) format" (`docs/artefacts-windows.md`).
//!
//! A file is a 4096-byte header then 64 KiB *chunks*; a chunk holds event
//! records, each a FILETIME and a *binary XML* stream: tokens for elements,
//! attributes and values, almost always one **template instance** (the
//! `<Event>` skeleton, with `%n` placeholders) plus the array of values that
//! fill it. Names are stored once per chunk and referenced by chunk-relative
//! offset. Each record is expanded into a small tree ([`El`]) from which the
//! well-known fields ([`Event`]) are read and the XML text rendered.
//!
//! The file is evidence read as it is: every offset and size is checked
//! against the record's own bounds, depth, node count and value sizes are
//! capped, and a damaged record is skipped, never a reason to stop.

use std::sync::Arc;

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};
use crate::viewer::xml::{El, Node};

const FILE_HEADER: usize = 4096;
const CHUNK: usize = 65_536;
/// Event records start here in a chunk.
const RECORDS_AT: usize = 512;
/// Nodes at most per record, element depth and template nesting.
const MAX_NODES: usize = 20_000;
const MAX_DEPTH: usize = 64;
const MAX_TEMPLATE_DEPTH: usize = 8;
/// A file read at most (a log is capped by Windows at a few GB; chunks are
/// read one at a time, so this only refuses an absurd size).
const MAX_CHUNKS: u64 = 1 << 20;

fn err(m: impl AsRef<str>) -> ForensicsError {
    ForensicsError::FileSystem(format!("EVTX : {}", m.as_ref()))
}

pub struct Evtx {
    src: Arc<dyn DataSource>,
    pub chunks: usize,
    /// The file header's flags: written to but not closed cleanly / full.
    pub dirty: bool,
    pub full: bool,
}

/// One event, expanded.
pub struct Record {
    pub record_id: u64,
    /// When the record was written (naive UTC); the event's own time is in
    /// [`Event::time`].
    pub written: Option<String>,
    pub(crate) root: El,
}

/// What `<System>` and `<EventData>` say, by well-known name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    pub provider: String,
    /// `Provider@Guid` (`{...}`): a manifest's provider; empty for a classic
    /// one (`EventSourceName`).
    pub provider_guid: String,
    pub event_id: u32,
    /// `EventID@Qualifiers`: a classic event's message is `qualifiers << 16 | id`.
    pub qualifiers: Option<u32>,
    pub version: Option<u32>,
    pub level: Option<u32>,
    pub task: Option<u32>,
    pub keywords: String,
    /// `TimeCreated@SystemTime`, naive UTC.
    pub time: Option<String>,
    pub record_id: u64,
    pub channel: String,
    pub computer: String,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub user_sid: String,
    /// `EventData` (`Data` by `Name`, or in order) and `UserData` fields.
    pub data: Vec<(String, String)>,
}

impl Record {
    pub fn event(&self) -> Event {
        let mut ev = Event {
            record_id: self.record_id,
            ..Default::default()
        };
        let text = |e: Option<&El>| e.map(|e| e.text().trim().to_string()).unwrap_or_default();
        let num = |s: &str| s.trim().parse::<u32>().ok();
        if let Some(sys) = self.root.find("System") {
            ev.provider = sys
                .child("Provider")
                .and_then(|p| p.attr("Name"))
                .unwrap_or("")
                .to_string();
            ev.provider_guid = sys
                .child("Provider")
                .and_then(|p| p.attr("Guid"))
                .unwrap_or("")
                .to_string();
            ev.event_id = num(&text(sys.child("EventID"))).unwrap_or(0);
            ev.qualifiers = sys
                .child("EventID")
                .and_then(|e| e.attr("Qualifiers"))
                .and_then(num);
            ev.version = num(&text(sys.child("Version")));
            ev.level = num(&text(sys.child("Level")));
            ev.task = num(&text(sys.child("Task")));
            ev.keywords = text(sys.child("Keywords"));
            ev.time = sys
                .child("TimeCreated")
                .and_then(|t| t.attr("SystemTime"))
                .map(|t| t.to_string());
            ev.channel = text(sys.child("Channel"));
            ev.computer = text(sys.child("Computer"));
            ev.process_id = sys
                .child("Execution")
                .and_then(|e| e.attr("ProcessID"))
                .and_then(num);
            ev.thread_id = sys
                .child("Execution")
                .and_then(|e| e.attr("ThreadID"))
                .and_then(num);
            ev.user_sid = sys
                .child("Security")
                .and_then(|s| s.attr("UserID"))
                .unwrap_or("")
                .to_string();
        }
        for container in ["EventData", "UserData"] {
            if let Some(d) = self.root.child(container) {
                collect_data(d, &mut ev.data, 0);
            }
        }
        if ev.time.is_none() {
            ev.time = self.written.clone();
        }
        ev
    }

    /// The event as XML text (what Event Viewer's "XML view" shows).
    pub fn xml(&self) -> String {
        let mut out = String::new();
        render(&self.root, 0, &mut out);
        out
    }
}

/// `Data` elements by name (or by position when unnamed), and the leaf
/// elements of `UserData` by their own name.
fn collect_data(e: &El, out: &mut Vec<(String, String)>, depth: usize) {
    if depth > 8 {
        return;
    }
    let mut unnamed = 0;
    for c in e.elements() {
        if c.name == "Data" {
            let name = c.attr("Name").map(String::from).unwrap_or_else(|| {
                unnamed += 1;
                format!("Data{unnamed}")
            });
            out.push((name, c.text().trim().to_string()));
        } else if c.elements().next().is_none() {
            out.push((c.name.clone(), c.text().trim().to_string()));
        } else {
            collect_data(c, out, depth + 1);
        }
    }
}

fn escape(s: &str, attr: bool) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' if attr => o.push_str("&quot;"),
            c => o.push(c),
        }
    }
    o
}

fn render(e: &El, depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth.min(32));
    out.push_str(&format!("{pad}<{}", e.name));
    for (k, v) in &e.attrs {
        out.push_str(&format!(" {k}=\"{}\"", escape(v, true)));
    }
    if e.children.is_empty() {
        out.push_str("/>\n");
        return;
    }
    let only_text = e.children.iter().all(|n| matches!(n, Node::Text(_)));
    if only_text {
        out.push('>');
        out.push_str(&escape(&e.text(), false));
        out.push_str(&format!("</{}>\n", e.name));
        return;
    }
    out.push_str(">\n");
    for n in &e.children {
        match n {
            Node::El(c) => render(c, depth + 1, out),
            Node::Text(t) => {
                if !t.trim().is_empty() {
                    out.push_str(&format!("{pad}  {}\n", escape(t, false)));
                }
            }
        }
    }
    out.push_str(&format!("{pad}</{}>\n", e.name));
}

// --- Binary XML -------------------------------------------------------------

/// One substitution value of a template instance: its type and where its
/// bytes are in the chunk.
#[derive(Clone, Copy)]
struct Val {
    ty: u8,
    off: usize,
    len: usize,
}

struct Parser<'a> {
    /// The whole chunk: names and templates are referenced by offset in it.
    c: &'a [u8],
    nodes: usize,
    /// Where and why the first malformed token was met (for the tests and
    /// for a log that won't read).
    why: Option<(usize, &'static str)>,
    /// The items of the last string array substituted: an element holding
    /// only that array is one element an item, as Windows renders it
    /// (`<Data>a</Data><Data>b</Data>`, a classic event's strings).
    array: Option<Vec<String>>,
}

type Res<T> = Result<T, ()>;

fn utf16_at(c: &[u8], at: usize, chars: usize) -> Res<String> {
    let b = c.get(at..at.checked_add(chars * 2).ok_or(())?).ok_or(())?;
    let u: Vec<u16> = b
        .chunks_exact(2)
        .map(|x| u16::from_le_bytes([x[0], x[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&u))
}

fn sid(b: &[u8]) -> String {
    let (Some(&rev), Some(&n)) = (b.first(), b.get(1)) else {
        return String::new();
    };
    let Some(auth) = b.get(2..8) else {
        return String::new();
    };
    let authority = auth.iter().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let mut s = format!("S-{rev}-{authority}");
    for i in 0..usize::from(n).min(15) {
        match le32(b, 8 + i * 4) {
            Some(v) => s.push_str(&format!("-{v}")),
            None => break,
        }
    }
    s
}

fn guid(b: &[u8]) -> String {
    let Some(g) = b.get(..16) else {
        return String::new();
    };
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}}}",
        u32::from_le_bytes(g[0..4].try_into().unwrap()),
        u16::from_le_bytes(g[4..6].try_into().unwrap()),
        u16::from_le_bytes(g[6..8].try_into().unwrap()),
        g[8],
        g[9],
        g[10..]
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<String>()
    )
}

fn systemtime(b: &[u8]) -> String {
    let f = |i: usize| le16(b, i * 2).unwrap_or(0);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        f(0),
        f(1),
        f(3),
        f(4),
        f(5),
        f(6)
    )
}

/// A FILETIME as `YYYY-MM-DD HH:MM:SS.fffffff` (UTC): the fraction kept, the
/// events are timed finely.
fn filetime_text(ft: u64) -> String {
    match filetime_utc(ft) {
        Some(t) => format!("{t}.{:07}", ft % 10_000_000),
        None => String::new(),
    }
}

/// One scalar of type `ty` (base type, no array flag) from `b`.
fn scalar(ty: u8, b: &[u8]) -> String {
    let n = |len: usize| b.get(..len);
    match ty {
        0x01 => {
            let u: Vec<u16> = b
                .chunks_exact(2)
                .map(|x| u16::from_le_bytes([x[0], x[1]]))
                .collect();
            String::from_utf16_lossy(&u)
                .trim_end_matches('\0')
                .to_string()
        }
        0x02 => b
            .iter()
            .take_while(|&&x| x != 0)
            .map(|&x| x as char)
            .collect(),
        0x03 => n(1).map(|v| (v[0] as i8).to_string()).unwrap_or_default(),
        0x04 => n(1).map(|v| v[0].to_string()).unwrap_or_default(),
        0x05 => n(2)
            .map(|v| i16::from_le_bytes([v[0], v[1]]).to_string())
            .unwrap_or_default(),
        0x06 => n(2)
            .map(|v| u16::from_le_bytes([v[0], v[1]]).to_string())
            .unwrap_or_default(),
        0x07 => le32(b, 0)
            .map(|v| (v as i32).to_string())
            .unwrap_or_default(),
        0x08 => le32(b, 0).map(|v| v.to_string()).unwrap_or_default(),
        0x09 => le64(b, 0)
            .map(|v| (v as i64).to_string())
            .unwrap_or_default(),
        0x0A => le64(b, 0).map(|v| v.to_string()).unwrap_or_default(),
        0x0B => le32(b, 0)
            .map(|v| f32::from_bits(v).to_string())
            .unwrap_or_default(),
        0x0C => le64(b, 0)
            .map(|v| f64::from_bits(v).to_string())
            .unwrap_or_default(),
        0x0D => le32(b, 0)
            .map(|v| if v != 0 { "true" } else { "false" }.to_string())
            .unwrap_or_default(),
        0x0E => b.iter().map(|x| format!("{x:02X}")).collect(),
        0x0F => guid(b),
        0x10 => match b.len() {
            4 => le32(b, 0).map(|v| format!("0x{v:x}")).unwrap_or_default(),
            8 => le64(b, 0).map(|v| format!("0x{v:x}")).unwrap_or_default(),
            _ => String::new(),
        },
        0x11 => le64(b, 0).map(filetime_text).unwrap_or_default(),
        0x12 => systemtime(b),
        0x13 => sid(b),
        0x14 => le32(b, 0).map(|v| format!("0x{v:x}")).unwrap_or_default(),
        0x15 => le64(b, 0).map(|v| format!("0x{v:x}")).unwrap_or_default(),
        _ => b.iter().map(|x| format!("{x:02X}")).collect(),
    }
}

/// A value rendered as text: arrays element by element, joined by `, `.
fn value_text(ty: u8, b: &[u8]) -> String {
    if ty & 0x80 == 0 {
        return scalar(ty, b);
    }
    let base = ty & 0x7F;
    match base {
        0x01 => b
            .chunks(2)
            .collect::<Vec<_>>()
            .split(|c| *c == [0u8, 0u8])
            .map(|s| scalar(0x01, &s.concat()))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        0x02 => b
            .split(|&x| x == 0)
            .map(|s| scalar(0x02, s))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        _ => {
            let size = match base {
                0x03 | 0x04 => 1,
                0x05 | 0x06 => 2,
                0x07 | 0x08 | 0x0B | 0x0D | 0x14 => 4,
                0x09 | 0x0A | 0x0C | 0x11 | 0x15 => 8,
                0x0F | 0x12 => 16,
                _ => return scalar(base, b),
            };
            b.chunks_exact(size)
                .take(4096)
                .map(|c| scalar(base, c))
                .collect::<Vec<_>>()
                .join(", ")
        }
    }
}

impl Parser<'_> {
    fn fail<T>(&mut self, at: usize, why: &'static str) -> Res<T> {
        self.why.get_or_insert((at, why));
        Err(())
    }

    fn byte(&self, at: usize) -> Res<u8> {
        self.c.get(at).copied().ok_or(())
    }
    fn u16(&self, at: usize) -> Res<usize> {
        le16(self.c, at).map(usize::from).ok_or(())
    }
    fn u32(&self, at: usize) -> Res<usize> {
        le32(self.c, at).map(|v| v as usize).ok_or(())
    }

    fn count(&mut self) -> Res<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(());
        }
        Ok(())
    }

    /// A name stored at chunk offset `off`: inline (right here, `*pos`) when
    /// `off == *pos`, which then moves past it.
    fn name(&self, off: usize, pos: &mut usize) -> Res<String> {
        let chars = self.u16(off + 6)?;
        let s = utf16_at(self.c, off + 8, chars)?;
        if off == *pos {
            *pos = off + 8 + chars * 2 + 2;
        }
        Ok(s)
    }

    /// A value's text for substitution `id` of `vals`.
    fn substitution(&mut self, vals: &[Val], id: usize, depth: usize) -> Res<Vec<Node>> {
        let v = *vals.get(id).ok_or(())?;
        if v.ty == 0x00 || v.len == 0 && v.ty != 0x21 {
            return Ok(Vec::new());
        }
        if v.ty == 0x21 {
            // A nested binary XML fragment.
            let mut pos = v.off;
            return self.stream(&mut pos, v.off + v.len, &[], depth + 1);
        }
        let b = self.c.get(v.off..v.off + v.len).ok_or(())?;
        let text = value_text(v.ty, b);
        self.array = match v.ty {
            0x81 => Some(
                b.chunks(2)
                    .collect::<Vec<_>>()
                    .split(|c| *c == [0u8, 0u8])
                    .map(|s| scalar(0x01, &s.concat()))
                    .take(4096)
                    .collect(),
            ),
            0x82 => Some(
                b.split(|&x| x == 0)
                    .map(|s| scalar(0x02, s))
                    .take(4096)
                    .collect(),
            ),
            _ => None,
        };
        // The array's last NUL ends it: no empty item after it.
        if let Some(items) = &mut self.array {
            if items.last().is_some_and(String::is_empty) {
                items.pop();
            }
        }
        Ok(vec![Node::Text(text)])
    }

    /// The tokens from `*pos` to `end` (or an end-of-file token) as nodes.
    fn stream(
        &mut self,
        pos: &mut usize,
        end: usize,
        vals: &[Val],
        depth: usize,
    ) -> Res<Vec<Node>> {
        if depth > MAX_DEPTH + MAX_TEMPLATE_DEPTH {
            return Err(());
        }
        let mut out = Vec::new();
        while *pos < end {
            match self.byte(*pos)? & 0x3F {
                0x00 => {
                    *pos += 1;
                    break;
                }
                0x02..=0x04 => break,
                _ => out.extend(self.token(pos, end, vals, depth)?),
            }
        }
        Ok(out)
    }

    /// One token that stands for content: an element, a value, a
    /// substitution, a template instance...
    fn token(&mut self, pos: &mut usize, end: usize, vals: &[Val], depth: usize) -> Res<Vec<Node>> {
        self.count()?;
        let tok = self.byte(*pos)?;
        match tok & 0x3F {
            0x0F => {
                *pos += 4;
                Ok(Vec::new())
            }
            0x01 => {
                let before = self.array.take();
                let el = self.element(pos, tok & 0x40 != 0, vals, depth)?;
                let array = std::mem::replace(&mut self.array, before);
                match array {
                    Some(items) if el.children.len() == 1 => Ok(items
                        .into_iter()
                        .map(|t| {
                            Node::El(El {
                                name: el.name.clone(),
                                attrs: el.attrs.clone(),
                                children: vec![Node::Text(t)],
                            })
                        })
                        .collect()),
                    _ => Ok(vec![Node::El(el)]),
                }
            }
            0x05 => {
                // type, then (for a string) a length in characters.
                let ty = self.byte(*pos + 1)?;
                if ty != 0x01 {
                    return self.fail(*pos, "value token of a type other than string");
                }
                let chars = self.u16(*pos + 2)?;
                let s = utf16_at(self.c, *pos + 4, chars)?;
                *pos += 4 + chars * 2;
                Ok(vec![Node::Text(s)])
            }
            0x0D | 0x0E => {
                let id = self.u16(*pos + 1)?;
                *pos += 4;
                self.substitution(vals, id, depth)
            }
            0x07 => {
                let chars = self.u16(*pos + 1)?;
                let s = utf16_at(self.c, *pos + 3, chars)?;
                *pos += 3 + chars * 2;
                Ok(vec![Node::Text(s)])
            }
            0x08 => {
                let ch = char::from_u32(self.u16(*pos + 1)? as u32).unwrap_or('\u{FFFD}');
                *pos += 3;
                Ok(vec![Node::Text(ch.to_string())])
            }
            0x09 => {
                let off = self.u32(*pos + 1)?;
                *pos += 5;
                let name = self.name(off, pos)?;
                let s = match name.as_str() {
                    "lt" => "<",
                    "gt" => ">",
                    "amp" => "&",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => "",
                };
                Ok(vec![Node::Text(s.to_string())])
            }
            0x0C => self.template(pos, end, depth),
            _ => self.fail(*pos, "unknown token"),
        }
    }

    /// `<name attrs> children </name>` from an open-start-element token.
    fn element(&mut self, pos: &mut usize, attrs: bool, vals: &[Val], depth: usize) -> Res<El> {
        if depth > MAX_DEPTH + MAX_TEMPLATE_DEPTH {
            return Err(());
        }
        // token, dependency id (2), data size (4), name offset (4).
        let off = self.u32(*pos + 7)?;
        *pos += 11;
        let name = self.name(off, pos)?;
        let mut el = El {
            name,
            ..Default::default()
        };
        if attrs {
            let size = self.u32(*pos)?;
            *pos += 4;
            let list_end = pos.checked_add(size).ok_or(())?;
            while *pos < list_end {
                self.count()?;
                let tok = self.byte(*pos)?;
                if tok & 0x3F != 0x06 {
                    return self.fail(*pos, "attribute list holds something else");
                }
                let aoff = self.u32(*pos + 1)?;
                *pos += 5;
                let aname = self.name(aoff, pos)?;
                let value = self.token(pos, list_end, vals, depth + 1)?;
                let text: String = value
                    .iter()
                    .map(|n| match n {
                        Node::Text(t) => t.clone(),
                        Node::El(e) => e.text(),
                    })
                    .collect();
                el.attrs.push((aname, text));
            }
            *pos = list_end;
        }
        // An array in an attribute is not the element's content.
        self.array = None;
        match self.byte(*pos)? {
            0x02 => {
                *pos += 1;
                loop {
                    let t = self.byte(*pos)? & 0x3F;
                    if t == 0x04 {
                        *pos += 1;
                        break;
                    }
                    if t == 0x00 {
                        return self.fail(*pos, "end of stream inside an element");
                    }
                    let end = self.c.len();
                    let kids = self.token(pos, end, vals, depth + 1)?;
                    el.children.extend(kids);
                }
            }
            0x03 => *pos += 1,
            _ => return self.fail(*pos, "element start not closed"),
        }
        Ok(el)
    }

    /// A template instance: its definition (inline, or an earlier one by
    /// offset), the values that fill it, and the definition expanded.
    fn template(&mut self, pos: &mut usize, _end: usize, depth: usize) -> Res<Vec<Node>> {
        if depth > MAX_TEMPLATE_DEPTH + MAX_DEPTH {
            return Err(());
        }
        // token, unknown (1), template id (4), definition offset (4).
        let def_off = self.u32(*pos + 6)?;
        *pos += 10;
        let (data_at, data_len) = if def_off == *pos {
            // Inline: next offset (4), GUID (16), data size (4), then the data.
            let len = self.u32(def_off + 20)?;
            *pos = def_off + 24 + len;
            (def_off + 24, len)
        } else {
            (def_off + 24, self.u32(def_off + 20)?)
        };
        // The values: a count, count descriptors (size u16, type u8, 0), data.
        let count = self.u32(*pos)?;
        if count > 4096 {
            return Err(());
        }
        let mut at = *pos + 4;
        let mut sizes = Vec::with_capacity(count);
        for _ in 0..count {
            sizes.push((self.u16(at)?, self.byte(at + 2)?));
            at += 4;
        }
        let mut vals = Vec::with_capacity(count);
        for (len, ty) in sizes {
            if at + len > self.c.len() {
                return Err(());
            }
            vals.push(Val { ty, off: at, len });
            at += len;
        }
        *pos = at;
        let mut dpos = data_at;
        let dend = data_at.checked_add(data_len).ok_or(())?.min(self.c.len());
        self.stream(&mut dpos, dend, &vals, depth + 1)
    }
}

/// The record's binary XML (from its first byte up to `end`) as the root
/// element of the event.
fn parse_record(chunk: &[u8], start: usize, end: usize) -> Option<El> {
    parse_record_why(chunk, start, end).0
}

/// [`parse_record`], with where and why it gave up when it did.
fn parse_record_why(
    chunk: &[u8],
    start: usize,
    end: usize,
) -> (Option<El>, Option<(usize, &'static str)>) {
    let mut p = Parser {
        c: chunk,
        nodes: 0,
        why: None,
        array: None,
    };
    let mut pos = start;
    let nodes = p.stream(&mut pos, end, &[], 0);
    let root = nodes.ok().and_then(|nodes| {
        nodes.into_iter().find_map(|n| match n {
            Node::El(e) => Some(e),
            Node::Text(_) => None,
        })
    });
    (root, p.why)
}

impl Evtx {
    pub fn open(src: Arc<dyn DataSource>) -> Result<Evtx, ForensicsError> {
        let head = src
            .read_range(0..FILE_HEADER as u64)
            .map_err(|e| err(e.to_string()))?;
        if head.get(..8) != Some(b"ElfFile\0") {
            return Err(err(
                "pas un journal d'événements (signature `ElfFile` absente)",
            ));
        }
        let flags = le32(&head, 120).unwrap_or(0);
        let chunks = (src.len().saturating_sub(FILE_HEADER as u64) / CHUNK as u64).min(MAX_CHUNKS);
        Ok(Evtx {
            src,
            chunks: chunks as usize,
            dirty: flags & 1 != 0,
            full: flags & 2 != 0,
        })
    }

    /// The first and last record ids a chunk's header gives (`None` for a
    /// chunk that is not one): enough to name a page of a viewer without
    /// reading what it holds.
    pub fn chunk_ids(&self, i: usize) -> Option<(u64, u64)> {
        let at = (FILE_HEADER + i * CHUNK) as u64;
        let head = self.src.read_range(at..at + 40).ok()?;
        (head.get(..8) == Some(b"ElfChnk\0"))
            .then(|| (le64(&head, 24).unwrap_or(0), le64(&head, 32).unwrap_or(0)))
    }

    /// Visits every readable record in file order until `visit` returns
    /// `false`; returns how many records were damaged and skipped.
    pub fn records(&self, visit: &mut dyn FnMut(Record) -> bool) -> usize {
        self.records_in(0..self.chunks, visit)
    }

    /// [`Evtx::records`] over the chunks `range` only.
    pub fn records_in(
        &self,
        range: std::ops::Range<usize>,
        visit: &mut dyn FnMut(Record) -> bool,
    ) -> usize {
        let mut skipped = 0;
        for i in range.start..range.end.min(self.chunks) {
            let at = (FILE_HEADER + i * CHUNK) as u64;
            let Ok(chunk) = self.src.read_range(at..at + CHUNK as u64) else {
                continue;
            };
            if chunk.len() < CHUNK || chunk.get(..8) != Some(b"ElfChnk\0") {
                continue;
            }
            // Records end where the chunk's free space begins.
            let free = (le32(&chunk, 48).unwrap_or(CHUNK as u32) as usize).clamp(RECORDS_AT, CHUNK);
            let mut off = RECORDS_AT;
            while off + 28 <= free {
                if le32(&chunk, off) != Some(0x0000_2A2A) {
                    break;
                }
                let size = le32(&chunk, off + 4).unwrap_or(0) as usize;
                if size < 28
                    || off + size > CHUNK
                    || le32(&chunk, off + size - 4) != Some(size as u32)
                {
                    skipped += 1;
                    break;
                }
                let id = le64(&chunk, off + 8).unwrap_or(0);
                let written = le64(&chunk, off + 16).and_then(filetime_utc);
                match parse_record(&chunk, off + 24, off + size - 4) {
                    Some(root) => {
                        if !visit(Record {
                            record_id: id,
                            written,
                            root,
                        }) {
                            return skipped;
                        }
                    }
                    None => skipped += 1,
                }
                off += size;
            }
        }
        skipped
    }
}

#[cfg(test)]
pub(crate) mod tests;
