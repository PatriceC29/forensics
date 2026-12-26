//! Android Binary XML (`ABX`), the format Android 12 and later write its system
//! XML files in (`packages.xml`, `users/<n>.xml`, `runtime-permissions.xml`...):
//! the magic `ABX\0`, then tokens. A token byte holds the kind in its low
//! nibble (2 start tag, 3 end tag, 4 text, 15 attribute...) and, for an
//! attribute, the type of the value in its high nibble. Names are interned
//! strings (a 16-bit index into a table the stream builds, `0xFFFF` introducing
//! a new one), strings are Java's `writeUTF` (16-bit length), numbers big-endian.
//!
//! The document is rewritten as XML text for the readers that already parse it.
//!
//! Untrusted bytes: every read is checked against what is left, the nesting and
//! the size of the text produced are capped, nothing panics.

use base64::Engine;

/// Decodes Java's "modified UTF-8" (`DataOutput::writeUTF`, which ABX strings
/// use): a NUL is `C0 80`, and a character above U+FFFF is a surrogate pair of
/// two three-byte sequences (CESU-8). `String::from_utf8_lossy` mangles both.
/// A malformed sequence becomes the replacement character, never a panic.
fn mutf8(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let unit = if b < 0x80 {
            i += 1;
            u16::from(b)
        } else if b & 0xE0 == 0xC0 {
            // Two bytes: 110xxxxx 10xxxxxx (covers `C0 80` = U+0000).
            match bytes.get(i + 1) {
                Some(&b2) if b2 & 0xC0 == 0x80 => {
                    i += 2;
                    (u16::from(b & 0x1F) << 6) | u16::from(b2 & 0x3F)
                }
                _ => {
                    i += 1;
                    0xFFFD
                }
            }
        } else if b & 0xF0 == 0xE0 {
            // Three bytes: 1110xxxx 10xxxxxx 10xxxxxx (may be a surrogate).
            match (bytes.get(i + 1), bytes.get(i + 2)) {
                (Some(&b2), Some(&b3)) if b2 & 0xC0 == 0x80 && b3 & 0xC0 == 0x80 => {
                    i += 3;
                    (u16::from(b & 0x0F) << 12) | (u16::from(b2 & 0x3F) << 6) | u16::from(b3 & 0x3F)
                }
                _ => {
                    i += 1;
                    0xFFFD
                }
            }
        } else {
            i += 1;
            0xFFFD
        };
        units.push(unit);
    }
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

/// Bytes of XML produced at most (a short tag can name a long interned string).
const MAX_OUT: usize = 128 << 20;
/// How deep elements are nested at most.
const MAX_DEPTH: usize = 256;

/// Whether `bytes` is an ABX document.
pub(crate) fn is_abx(bytes: &[u8]) -> bool {
    bytes.starts_with(b"ABX\0")
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    names: Vec<String>,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.bytes.len())?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Some(out)
    }

    fn u16(&mut self) -> Option<usize> {
        let b = self.take(2)?;
        Some(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn string(&mut self) -> Option<String> {
        let n = self.u16()?;
        Some(mutf8(self.take(n)?))
    }

    fn interned(&mut self) -> Option<String> {
        match self.u16()? {
            0xFFFF => {
                let s = self.string()?;
                self.names.push(s.clone());
                Some(s)
            }
            i => self.names.get(i).cloned(),
        }
    }

    /// The value of an attribute of type `kind` (the token's high nibble).
    fn value(&mut self, kind: u8) -> Option<String> {
        Some(match kind {
            0x10 => String::new(),
            0x20 => self.string()?,
            0x30 => self.interned()?,
            // `0x40` is written as hex in the text form, `0x50` (base64) as base64.
            0x40 => {
                let n = self.u16()?;
                self.take(n)?.iter().map(|b| format!("{b:02x}")).collect()
            }
            0x50 => {
                let n = self.u16()?;
                base64::engine::general_purpose::STANDARD.encode(self.take(n)?)
            }
            0x60 => i32::from_be_bytes(self.take(4)?.try_into().ok()?).to_string(),
            0x70 => format!("{:x}", u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
            0x80 => i64::from_be_bytes(self.take(8)?.try_into().ok()?).to_string(),
            0x90 => format!("{:x}", u64::from_be_bytes(self.take(8)?.try_into().ok()?)),
            0xA0 => f32::from_be_bytes(self.take(4)?.try_into().ok()?).to_string(),
            0xB0 => f64::from_be_bytes(self.take(8)?.try_into().ok()?).to_string(),
            0xC0 => "true".into(),
            0xD0 => "false".into(),
            _ => return None,
        })
    }
}

fn escape(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\n' | '\r' | '\t' => out.push(' '),
            // A control character cannot be written in XML 1.0.
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
}

/// `bytes` (an ABX document) as XML text; `None` when it is damaged or too big.
pub(crate) fn to_xml(bytes: &[u8]) -> Option<Vec<u8>> {
    if !is_abx(bytes) {
        return None;
    }
    let mut r = Reader {
        bytes,
        at: 4,
        names: Vec::new(),
    };
    let mut out = String::new();
    let mut open = false;
    let mut stack: Vec<String> = Vec::new();
    while r.at < bytes.len() {
        if out.len() > MAX_OUT {
            return None;
        }
        let token = r.take(1)?[0];
        match token & 0x0F {
            0 => {}
            1 => break,
            2 => {
                let name = r.interned()?;
                if stack.len() >= MAX_DEPTH {
                    return None;
                }
                if open {
                    out.push('>');
                }
                out.push('<');
                out.push_str(&name);
                open = true;
                stack.push(name);
            }
            3 => {
                let name = r.interned()?;
                // The end names the element open.
                if stack.pop().as_deref() != Some(name.as_str()) {
                    return None;
                }
                if open {
                    out.push_str("/>");
                    open = false;
                } else {
                    out.push_str("</");
                    out.push_str(&name);
                    out.push('>');
                }
            }
            15 => {
                let name = r.interned()?;
                let value = r.value(token & 0xF0)?;
                // An attribute follows its start tag.
                if !open {
                    return None;
                }
                out.push(' ');
                out.push_str(&name);
                out.push_str("=\"");
                escape(&value, &mut out);
                out.push('"');
            }
            // Text, CDATA, entity reference, whitespace, instruction, comment,
            // doctype: a string each.
            4..=10 => {
                let text = r.string()?;
                if matches!(token & 0x0F, 4 | 5 | 7) {
                    if open {
                        out.push('>');
                        open = false;
                    }
                    escape(&text, &mut out);
                }
            }
            _ => return None,
        }
    }
    Some(out.into_bytes())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn name(out: &mut Vec<u8>, known: &mut Vec<&'static str>, s: &'static str) {
        match known.iter().position(|k| *k == s) {
            Some(i) => out.extend((i as u16).to_be_bytes()),
            None => {
                known.push(s);
                out.extend([0xFF, 0xFF]);
                out.extend((s.len() as u16).to_be_bytes());
                out.extend(s.as_bytes());
            }
        }
    }

    /// `<user id="7" created="1a" admin="true" name="a&b"><note>hi</note><user/>`.
    pub(crate) fn sample() -> Vec<u8> {
        let mut o = b"ABX\0".to_vec();
        let mut k = Vec::new();
        o.push(0x10); // start document
        o.push(0x32);
        name(&mut o, &mut k, "user");
        o.push(0x6F); // int attribute
        name(&mut o, &mut k, "id");
        o.extend(7i32.to_be_bytes());
        o.push(0x9F); // long, hexadecimal
        name(&mut o, &mut k, "created");
        o.extend(0x1au64.to_be_bytes());
        o.push(0xCF); // true
        name(&mut o, &mut k, "admin");
        o.push(0x2F); // string
        name(&mut o, &mut k, "name");
        o.extend(3u16.to_be_bytes());
        o.extend(b"a&b");
        o.push(0x32);
        name(&mut o, &mut k, "note");
        o.push(0x24); // text
        o.extend(2u16.to_be_bytes());
        o.extend(b"hi");
        o.push(0x33);
        name(&mut o, &mut k, "note");
        o.push(0x32);
        name(&mut o, &mut k, "user");
        o.push(0x33);
        name(&mut o, &mut k, "user");
        o.push(0x33);
        name(&mut o, &mut k, "user");
        o.push(0x11); // end document
        o
    }

    #[test]
    fn modified_utf8_and_base64_are_decoded() {
        // NUL is `C0 80`; a supplementary character (emoji) is a surrogate pair
        // of two three-byte sequences (CESU-8). `from_utf8_lossy` mangles both.
        assert_eq!(mutf8(&[0xC0, 0x80]), "\0");
        // U+1F600 GRINNING FACE: surrogates D83D DE00 in CESU-8.
        let emoji = [0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80];
        assert_eq!(mutf8(&emoji), "\u{1F600}");
        assert_eq!(mutf8(b"ascii"), "ascii");
        // A truncated sequence becomes the replacement character, never a panic.
        assert_eq!(mutf8(&[0xE0, 0x80]), "\u{FFFD}\u{FFFD}");
        // `0x50` (TYPE_BYTES_BASE64) comes out as base64, `0x40` as hex.
        let mut r = Reader {
            bytes: &[0, 3, 1, 2, 3],
            at: 0,
            names: Vec::new(),
        };
        assert_eq!(r.value(0x50).as_deref(), Some("AQID"));
        let mut r = Reader {
            bytes: &[0, 3, 1, 2, 3],
            at: 0,
            names: Vec::new(),
        };
        assert_eq!(r.value(0x40).as_deref(), Some("010203"));
    }

    #[test]
    fn a_document_becomes_xml() {
        let xml = String::from_utf8(to_xml(&sample()).unwrap()).unwrap();
        assert_eq!(
            xml,
            r#"<user id="7" created="1a" admin="true" name="a&amp;b"><note>hi</note><user/></user>"#
        );
        // The readers' XML parser takes it.
        let root = crate::viewer::xml::parse(xml.as_bytes()).unwrap();
        assert_eq!(root.attr("id"), Some("7"));
    }

    #[test]
    fn a_damaged_document_is_refused_never_panicked_on() {
        let good = sample();
        assert!(to_xml(b"<a/>").is_none());
        for cut in 0..good.len() {
            let _ = to_xml(&good[..cut]);
        }
        for i in 4..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0xFF;
            let _ = to_xml(&bad);
        }
        // An end tag that names nothing open, an index past the table.
        assert!(to_xml(b"ABX\0\x33\x00\x05").is_none());
        // Nesting without end.
        let mut deep = b"ABX\0".to_vec();
        deep.extend([0x32, 0xFF, 0xFF, 0, 1, b'a']);
        for _ in 0..1000 {
            deep.extend([0x32, 0, 0]);
        }
        assert!(to_xml(&deep).is_none());
    }
}
