//! One message, read from its raw RFC 5322 / MIME bytes by `mail-parser`
//! (a vetted, pure-Rust parser: MIME structure, header encodings and
//! charsets are subtle). Two views of it:
//!
//! - [`summarize`]: what the case stores for the message list -- subject,
//!   correspondents, UTC date, ids for threading, attachment count, the
//!   client's own status flags -- from a full parse for ordinary messages,
//!   from the headers alone for a very large one;
//! - [`detail`]: what the reader shows -- every header decoded *and* as
//!   stored, the text and the **sanitized** HTML, the attachments, OpenPGP.
//!
//! Nothing here keeps the raw bytes: the message is re-read from its file
//! when shown, and the stored copy in the evidence is never altered.

use std::borrow::Cow;
use std::collections::HashMap;

use mail_parser::{
    Address, DateTime, HeaderName, HeaderValue, Message, MessageParser, MimeHeaders, PartType,
};
use serde::Serialize;

/// A message above this size is summarized from its headers alone (the
/// attachment count then comes from its top-level content type).
pub const FULL_PARSE_MAX: usize = 8 * 1024 * 1024;
/// Text shown at most (a longer body is cut, and says so).
const MAX_TEXT: usize = 4 * 1024 * 1024;
/// Header lines shown at most.
const MAX_HEADERS: usize = 2_000;

/// What the message list needs, and threading.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Summary {
    pub subject: String,
    pub from_name: String,
    pub from_addr: String,
    pub to: String,
    pub cc: String,
    /// UTC, `YYYY-MM-DD HH:MM:SS`.
    pub date: Option<String>,
    pub message_id: String,
    pub in_reply_to: String,
    pub references: Vec<String>,
    pub attachments: u32,
    /// The subject of an encrypted message once decrypted (the envelope says
    /// `...`): set when the keys of the profile opened it.
    pub subject_clear: Option<String>,
    /// The client's flags: `X-Mozilla-Status` and `X-Mozilla-Status2`
    /// together (Thunderbird writes the low and high halves apart).
    pub status: u32,
    pub pgp: Option<PgpKind>,
}

/// How a message uses OpenPGP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PgpKind {
    /// `multipart/encrypted` (RFC 3156) or an armored block in the body.
    Encrypted,
    /// `multipart/signed` with a PGP signature, or a clear-signed body.
    Signed,
}

fn addresses(a: Option<&Address>) -> (String, String, String) {
    let Some(first) = a.and_then(|a| a.iter().next()) else {
        return Default::default();
    };
    let list = a.map(address_text).unwrap_or_default();
    (
        first.name().unwrap_or_default().to_string(),
        first.address().unwrap_or_default().to_string(),
        list,
    )
}

/// An address list as `Name <addr>, addr2`.
pub fn address_text(a: &Address) -> String {
    a.iter()
        .map(|x| match (x.name(), x.address()) {
            (Some(n), Some(addr)) if !n.is_empty() => format!("{n} <{addr}>"),
            (_, Some(addr)) => addr.to_string(),
            (Some(n), None) => n.to_string(),
            _ => String::new(),
        })
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// A header date as the UTC text the case keeps.
fn utc(d: &DateTime) -> Option<String> {
    if !d.is_valid() {
        return None;
    }
    crate::dates::text(d.to_timestamp())
}

/// The message ids a `References` / `In-Reply-To` value holds.
fn ids(v: &HeaderValue) -> Vec<String> {
    match v {
        HeaderValue::Text(t) => vec![t.to_string()],
        HeaderValue::TextList(l) => l.iter().map(|s| s.to_string()).collect(),
        _ => Vec::new(),
    }
}

/// A flag header (`X-Mozilla-Status: 0009`) as a number.
fn hex_header(m: &Message, name: &str) -> u32 {
    m.header_raw(HeaderName::Other(Cow::Borrowed(name)))
        .and_then(|v| u32::from_str_radix(v.trim(), 16).ok())
        .unwrap_or(0)
}

/// Whether the message is signed or encrypted with OpenPGP, from its
/// top-level content type and its text.
fn pgp_kind(m: &Message) -> Option<PgpKind> {
    // S/MIME's encrypted body is shown the same way (opened with the case's
    // certificates, `mail::smime`).
    if super::smime::is_encrypted(m) {
        return Some(PgpKind::Encrypted);
    }
    if let Some(ct) = m.content_type() {
        let sub = ct.subtype().unwrap_or_default().to_ascii_lowercase();
        let protocol = ct
            .attribute("protocol")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ct.ctype().eq_ignore_ascii_case("multipart") {
            if sub == "encrypted" && protocol.contains("pgp") {
                return Some(PgpKind::Encrypted);
            }
            if sub == "signed" && protocol.contains("pgp") {
                return Some(PgpKind::Signed);
            }
        }
    }
    // Inline: an armored block in a text part.
    for i in 0..m.text_body_count().min(4) {
        if let Some(t) = m.body_text(i) {
            if t.contains("-----BEGIN PGP MESSAGE-----") {
                return Some(PgpKind::Encrypted);
            }
            if t.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
                return Some(PgpKind::Signed);
            }
        }
    }
    None
}

/// Reads `raw` for the list. Never fails: what can't be read stays empty.
pub fn summarize(raw: &[u8]) -> Summary {
    summarize_with(raw, raw.len() <= FULL_PARSE_MAX)
}

/// [`summarize`] for a message parsed whole whatever its size (the caller holds it
/// all and has bounded it): the attachments are then counted, not guessed from
/// the headers -- what a big message with several attachments needs, which the
/// list otherwise showed as having one.
pub fn summarize_whole(raw: &[u8]) -> Summary {
    summarize_with(raw, true)
}

/// [`summarize`] for a message too large to read whole: `head` is its
/// first bytes, the headers are what is read.
pub fn summarize_head(head: &[u8]) -> Summary {
    summarize_with(head, false)
}

/// [`summarize`] and the attachments of the same message from one parse (a
/// message read whole): what the Mail treatment lists the attachments from
/// without reading it twice. Never fails.
pub fn summarize_with_attachments(raw: &[u8]) -> (Summary, Vec<Attachment>) {
    match MessageParser::default().parse(raw) {
        Some(m) => (summary_of(&m, true), attachments_of(&m)),
        None => (Summary::default(), Vec::new()),
    }
}

fn summarize_with(raw: &[u8], full: bool) -> Summary {
    let parser = MessageParser::default();
    let Some(m) = (if full {
        parser.parse(raw)
    } else {
        parser.parse_headers(raw)
    }) else {
        return Summary {
            ..Default::default()
        };
    };
    summary_of(&m, full)
}

/// `m` (parsed whole when `full`, its headers only otherwise) as the list needs it.
fn summary_of(m: &Message, full: bool) -> Summary {
    let (from_name, from_addr, _) = addresses(m.from());
    let (_, _, to) = addresses(m.to());
    let (_, _, cc) = addresses(m.cc());
    let attachments = if full {
        m.attachment_count() as u32
    } else {
        // Headers alone: a mixed multipart almost always carries one.
        u32::from(
            m.content_type()
                .is_some_and(|c| c.subtype().is_some_and(|s| s.eq_ignore_ascii_case("mixed"))),
        )
    };
    Summary {
        subject: m.subject().unwrap_or_default().to_string(),
        from_name,
        from_addr,
        to,
        cc,
        date: m.date().and_then(utc),
        message_id: m.message_id().unwrap_or_default().to_string(),
        in_reply_to: ids(m.in_reply_to()).into_iter().next().unwrap_or_default(),
        references: ids(m.references()),
        attachments,
        subject_clear: None,
        status: hex_header(m, "X-Mozilla-Status") | hex_header(m, "X-Mozilla-Status2"),
        pgp: if full { pgp_kind(m) } else { None },
    }
}

// ---- the full-text index ---------------------------------------------------

/// Characters of a message's body kept for the full-text index.
pub const MAX_INDEXED_BODY: usize = 256 * 1024;

/// What the full-text index takes of a message: the columns searched apart.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SearchText {
    pub subject: String,
    /// Sender, recipients and copies, names and addresses.
    pub people: String,
    /// The text parts (an HTML-only body is turned into text by the parser),
    /// cut at [`MAX_INDEXED_BODY`].
    pub body: String,
    /// The attachments' file names.
    pub files: String,
}

/// [`SearchText`] of an already parsed message.
pub fn search_text_of(m: &Message) -> SearchText {
    let mut people = Vec::new();
    for a in [m.from(), m.to(), m.cc(), m.bcc()].into_iter().flatten() {
        people.push(address_text(a));
    }
    let mut body = String::new();
    for i in 0..m.text_body_count().min(8) {
        let Some(t) = m.body_text(i) else { continue };
        if !body.is_empty() {
            body.push('\n');
        }
        let room = MAX_INDEXED_BODY.saturating_sub(body.len());
        let mut end = t.len().min(room);
        while !t.is_char_boundary(end) {
            end -= 1;
        }
        body.push_str(&t[..end]);
        if body.len() >= MAX_INDEXED_BODY {
            break;
        }
    }
    let files = m
        .attachments()
        .filter_map(|p| p.attachment_name())
        .collect::<Vec<_>>()
        .join("\n");
    SearchText {
        subject: m.subject().unwrap_or_default().to_string(),
        people: people.join(", "),
        body,
        files,
    }
}

/// [`SearchText`] of `raw`; empty when it isn't a message.
pub fn search_text(raw: &[u8]) -> SearchText {
    MessageParser::default()
        .parse(raw)
        .map(|m| search_text_of(&m))
        .unwrap_or_default()
}

// ---- the reader's view ------------------------------------------------------

/// One header line: decoded for reading, and as stored.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HeaderLine {
    pub name: String,
    /// MIME encoded words and address lists decoded.
    pub value: String,
    /// The field as stored (folding removed), when it differs.
    pub original: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    /// Position among the message's attachments.
    pub index: u32,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub content_id: Option<String>,
    /// Shown in the body (referenced by `cid:`), not a file the sender attached.
    pub inline: bool,
    /// A message attached to the message.
    pub is_message: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Pgp {
    /// `encrypted`, `signed` or `none`.
    pub kind: Option<PgpKind>,
    /// `mime` (RFC 3156) or `inline` (armored text).
    pub form: &'static str,
    /// What the headers add: Autocrypt, Enigmail...
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    pub headers: Vec<HeaderLine>,
    pub text: Option<String>,
    /// Sanitized: no script, no style, no link, no remote resource.
    pub html: Option<String>,
    /// The body was longer than what is shown.
    pub truncated: bool,
    pub attachments: Vec<Attachment>,
    pub pgp: Pgp,
    pub size: u64,
}

/// A decoded header value as text.
fn value_text(v: &HeaderValue) -> String {
    match v {
        HeaderValue::Text(t) => t.to_string(),
        HeaderValue::TextList(l) => l
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(" "),
        HeaderValue::Address(a) => address_text(a),
        HeaderValue::DateTime(d) => utc(d)
            .map(|u| format!("{u} UTC"))
            .unwrap_or_else(|| d.to_rfc3339()),
        HeaderValue::ContentType(c) => {
            let mut s = c.ctype().to_string();
            if let Some(sub) = c.subtype() {
                s.push('/');
                s.push_str(sub);
            }
            for a in c.attributes().unwrap_or_default() {
                s.push_str(&format!("; {}={}", a.name, a.value));
            }
            s
        }
        _ => String::new(),
    }
}

fn unfold(s: &str) -> String {
    s.split(['\r', '\n'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn headers_of(m: &Message, raw: &[u8]) -> Vec<HeaderLine> {
    m.headers()
        .iter()
        .take(MAX_HEADERS)
        .map(|h| {
            let stored = raw
                .get(h.offset_start as usize..h.offset_end as usize)
                .map(|b| unfold(&String::from_utf8_lossy(b)))
                .unwrap_or_default();
            let decoded = match value_text(&h.value) {
                s if s.is_empty() => stored.clone(),
                s => s,
            };
            HeaderLine {
                name: h.name.as_str().to_string(),
                original: (decoded != stored && !stored.is_empty()).then_some(stored),
                value: decoded,
            }
        })
        .collect()
}

/// The inline pictures of `m` as `(content id, data URI)`, in the order of the
/// message's parts.
fn inline_image_list(m: &Message) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for p in m.attachments() {
        let (Some(id), Some(uri)) = (p.content_id(), picture_uri(p)) else {
            continue;
        };
        out.push((id.trim_matches(['<', '>']).to_string(), uri));
    }
    out
}

/// A picture part as a `data:` URI -- only the formats a browser draws without
/// scripting, and not a huge one.
fn picture_uri(p: &mail_parser::MessagePart) -> Option<String> {
    let ct = p.content_type()?;
    if !ct.ctype().eq_ignore_ascii_case("image") || p.len() > 4 * 1024 * 1024 {
        return None;
    }
    let mime = format!(
        "image/{}",
        ct.subtype().unwrap_or("png").to_ascii_lowercase()
    );
    matches!(
        mime.as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp"
    )
    .then(|| format!("data:{mime};base64,{}", base64(p.contents())))
}

/// The HTML body of `m`. A message may split it over several parts -- Apple Mail's
/// rich text with attachments is a `multipart/mixed` of HTML chunks with the
/// attachments between them, and the first chunk alone can be an empty `<div>`: the
/// chunks are put end to end, and an inline picture among them (the parts of the body
/// include it) is drawn where it lies.
fn html_body(m: &Message) -> Option<String> {
    let count = m.html_body_count();
    if count <= 1 {
        return m.body_html(0).map(Cow::into_owned);
    }
    let mut out = String::new();
    for (i, &id) in m.html_body.iter().enumerate() {
        // The body's parts are the HTML chunks and the inline pictures between them.
        if let Some(chunk) = m.body_html(i) {
            out.push_str(&chunk);
        } else if let Some(uri) = m.parts.get(id as usize).and_then(picture_uri) {
            out.push_str(&format!("<img src=\"{uri}\">"));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The text body of `m`, its chunks end to end (see [`html_body`]).
fn text_body(m: &Message) -> Option<String> {
    let count = m.text_body_count();
    if count <= 1 {
        return m.body_text(0).map(Cow::into_owned);
    }
    let parts: Vec<Cow<str>> = (0..count).filter_map(|i| m.body_text(i)).collect();
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// What a picture shown by position says on hover.
const BOUND_BY_POSITION: &str = "Picture of this message, shown here by position: the cid: reference of this image names no part of the message";

/// A message the client rewrote (a reply or a forward through a webmail) often keeps
/// pictures that its HTML names with another `cid:` than the parts carry: the images
/// would show as broken, while the message holds them (Apple Mail shows them after
/// the text). Each `cid:` reference that names no part is given, in the order of
/// the text, the next inline picture the HTML does not name -- and said so on
/// hover. Nothing is done when every reference names its part, or no picture is spare.
fn bind_unmatched_cids(html: &str, images: &[(String, String)]) -> String {
    let known: Vec<&str> = images.iter().map(|(c, _)| c.as_str()).collect();
    let lower = html.to_ascii_lowercase();
    // The references, in order of appearance, each once.
    let mut refs: Vec<String> = Vec::new();
    let mut at = 0;
    while let Some(i) = lower[at..].find("cid:") {
        let start = at + i + 4;
        let end = html[start..]
            .find(['"', '\'', ' ', '>', ')', '<', '\n', '\r'])
            .map_or(html.len(), |e| start + e);
        let token = &html[start..end];
        if !token.is_empty() && !refs.iter().any(|r| r == token) {
            refs.push(token.to_string());
        }
        at = end.max(start);
    }
    let named = |token: &str| known.iter().any(|k| k.eq_ignore_ascii_case(token));
    let unmatched: Vec<&String> = refs.iter().filter(|r| !named(r)).collect();
    if unmatched.is_empty() {
        return html.to_string();
    }
    let mut spare = images
        .iter()
        .filter(|(c, _)| !refs.iter().any(|r| r.eq_ignore_ascii_case(c)))
        .map(|(c, _)| c.as_str());
    let mut out = html.to_string();
    for token in unmatched {
        let Some(cid) = spare.next() else {
            break;
        };
        let mut done = false;
        for quote in ['"', '\''] {
            let from = format!("src={quote}cid:{token}{quote}");
            if out.contains(&from) {
                let to =
                    format!("title={quote}{BOUND_BY_POSITION}{quote} src={quote}cid:{cid}{quote}");
                out = out.replace(&from, &to);
                done = true;
            }
        }
        if !done {
            out = out.replace(&format!("cid:{token}"), &format!("cid:{cid}"));
        }
    }
    out
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

/// HTML made safe to show: ammonia's allow-list with **no** `style`
/// element or attribute, **no link target**, and an image kept only when
/// its source is an embedded `data:` image -- nothing is ever fetched, and
/// nothing can run. (The reader also shows it in a sandboxed frame whose
/// own policy forbids every load: two independent barriers.)
pub fn sanitize_html(html: &str, cids: &HashMap<String, String>) -> String {
    let mut html = html.to_string();
    for (cid, uri) in cids {
        html = html
            .replace(&format!("cid:{cid}"), uri)
            .replace(&format!("CID:{cid}"), uri);
    }
    let mut b = ammonia::Builder::default();
    b.url_schemes(["data"].into_iter().collect())
        .clean_content_tags(["script", "style"].into_iter().collect())
        .rm_tags(["style", "link", "meta", "base", "form"])
        .link_rel(None)
        .attribute_filter(|element, attribute, value| match (element, attribute) {
            // Links are shown, never followed.
            ("a", "href") => None,
            ("img", "src") if !value.starts_with("data:image/") => None,
            (_, "style") => None,
            _ => Some(value.into()),
        })
        .set_tag_attribute_value("img", "alt", "image")
        .add_generic_attributes(["title"]);
    b.clean(&html).to_string()
}

fn pgp_detail(m: &Message, kind: Option<PgpKind>) -> Pgp {
    let mut notes = Vec::new();
    for name in [
        "Autocrypt",
        "Autocrypt-Gossip",
        "OpenPGP",
        "X-Enigmail-Version",
        "X-Pgp-Agent",
    ] {
        if let Some(v) = m.header_raw(HeaderName::Other(Cow::Borrowed(name))) {
            notes.push(format!("{name}: {}", unfold(v)));
        }
    }
    let mime = m.content_type().is_some_and(|c| {
        c.ctype().eq_ignore_ascii_case("multipart")
            && c.attribute("protocol")
                .is_some_and(|p| p.to_ascii_lowercase().contains("pgp"))
    });
    Pgp {
        kind,
        form: if super::smime::is_encrypted(m) {
            "smime"
        } else if mime {
            "mime"
        } else {
            "inline"
        },
        notes,
    }
}

/// The attachments of `m`, in order.
fn attachments_of(m: &Message) -> Vec<Attachment> {
    m.attachments()
        .enumerate()
        .map(|(i, p)| {
            let mime = p
                .content_type()
                .map(|c| match c.subtype() {
                    Some(s) => format!("{}/{}", c.ctype(), s),
                    None => c.ctype().to_string(),
                })
                .unwrap_or_else(|| "application/octet-stream".into());
            let inline = p
                .content_disposition()
                .is_some_and(|d| d.ctype().eq_ignore_ascii_case("inline"))
                && p.content_id().is_some();
            let is_message = matches!(p.body, PartType::Message(_));
            Attachment {
                index: i as u32,
                name: p.attachment_name().map(str::to_string).unwrap_or_else(|| {
                    if is_message {
                        "message.eml".into()
                    } else {
                        String::new()
                    }
                }),
                mime,
                size: p.len() as u64,
                content_id: p
                    .content_id()
                    .map(|c| c.trim_matches(['<', '>']).to_string()),
                inline,
                is_message,
            }
        })
        .collect()
}

/// Reads `raw` for the reader. `None` when it isn't a message at all.
pub fn detail(raw: &[u8]) -> Option<Detail> {
    let m = MessageParser::default().parse(raw)?;
    let cut = |s: String| -> (String, bool) {
        if s.len() > MAX_TEXT {
            let mut end = MAX_TEXT;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            (s[..end].to_string(), true)
        } else {
            (s, false)
        }
    };
    let (text, t1) = match text_body(&m) {
        Some(t) => {
            let (t, c) = cut(t);
            (Some(t), c)
        }
        None => (None, false),
    };
    let (html, t2) = match html_body(&m) {
        Some(h) => {
            let (h, c) = cut(h);
            let images = inline_image_list(&m);
            let h = bind_unmatched_cids(&h, &images);
            (Some(sanitize_html(&h, &images.into_iter().collect())), c)
        }
        None => (None, false),
    };
    let kind = pgp_kind(&m);
    Some(Detail {
        headers: headers_of(&m, raw),
        text,
        html,
        truncated: t1 || t2,
        attachments: attachments_of(&m),
        pgp: pgp_detail(&m, kind),
        size: raw.len() as u64,
    })
}

/// The attachments of `raw`, in order (empty when it isn't a message).
pub fn attachment_list(raw: &[u8]) -> Vec<Attachment> {
    MessageParser::default()
        .parse(raw)
        .map(|m| attachments_of(&m))
        .unwrap_or_default()
}

/// The bytes of attachment `index` of `raw`, with its name and type.
pub fn attachment_bytes(raw: &[u8], index: u32) -> Option<(String, String, Vec<u8>)> {
    let m = MessageParser::default().parse(raw)?;
    let list = attachments_of(&m);
    let info = list.get(index as usize)?.clone();
    let part = m.attachments().nth(index as usize)?;
    Some((info.name, info.mime, part.contents().to_vec()))
}

#[cfg(test)]
mod tests;
