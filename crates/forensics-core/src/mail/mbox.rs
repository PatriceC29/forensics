//! Splitting an mbox file into its messages, the way Thunderbird does: a
//! message starts at a line beginning `From ` that looks like an envelope
//! line (a time `hh:mm` follows -- `From - Wed Oct  7 10:03:11 2026`,
//! `From sender@x.org Wed Oct  7 10:03:11 2026`); every other line, a
//! `>From ` included, belongs to the message above. Read through
//! [`DataSource`] in blocks: a multi-GB mailbox is never in memory.

use crate::datasource::DataSource;

const BLOCK: usize = 1 << 20;
/// An envelope line is short; a longer "From " line is text.
const MAX_ENVELOPE: usize = 1024;

/// One message of the file: where its bytes are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The envelope line's offset.
    pub start: u64,
    /// The message proper: after the envelope line, before the blank line
    /// that separates it from the next one.
    pub body: u64,
    pub end: u64,
}

impl Entry {
    pub fn len(&self) -> u64 {
        self.end - self.body
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Whether `line` (without its end of line) is an envelope line.
pub fn is_envelope(line: &[u8]) -> bool {
    if !line.starts_with(b"From ") || line.len() > MAX_ENVELOPE {
        return false;
    }
    // Thunderbird writes a draft's as a bare `From ` (seen on a real
    // profile): nothing after it to look for.
    if line.trim_ascii() == b"From" {
        return true;
    }
    // `dd:dd` somewhere after the sender.
    line.windows(5).any(|w| {
        w[0].is_ascii_digit()
            && w[1].is_ascii_digit()
            && w[2] == b':'
            && w[3].is_ascii_digit()
            && w[4].is_ascii_digit()
    })
}

/// The first line of a file, without its end of line.
fn first_line(source: &dyn DataSource) -> Vec<u8> {
    let head = source
        .read_range(0..MAX_ENVELOPE as u64)
        .unwrap_or_default();
    let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    line.strip_suffix(b"\r").unwrap_or(line).to_vec()
}

/// A file that opens straight on a header (`Delivered-To: …`), its first
/// message's envelope line missing: an IMAP folder cache of a real profile
/// was like that. Its first message starts at offset 0.
fn starts_with_header(line: &[u8]) -> bool {
    let name = line.iter().position(|&b| b == b':');
    matches!(name, Some(n) if n > 0
        && line[..n].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && line[0].is_ascii_alphabetic())
}

/// Whether the file starts like an mbox.
pub fn looks_like_mbox(source: &dyn DataSource) -> bool {
    let line = first_line(source);
    is_envelope(&line) || starts_with_header(&line)
}

/// Calls `visit` for each message in file order; it stops when `visit`
/// returns `false`. Returns how many messages there are (up to the stop).
pub fn scan(source: &dyn DataSource, visit: &mut dyn FnMut(Entry) -> bool) -> u64 {
    let len = source.len();
    let mut count = 0u64;
    // The envelope line being read: (its offset, where the next line starts).
    let first = first_line(source);
    let headerless = !is_envelope(&first) && starts_with_header(&first);
    let mut open: Option<(u64, u64)> = headerless.then_some((0, 0));
    // Without envelope lines, a message starts where its first header
    // (`Delivered-To:`, as the file's first line has it) follows a blank line.
    let opening: Option<Vec<u8>> = headerless.then(|| {
        let n = first.iter().position(|&b| b == b':').unwrap_or(0);
        first[..=n].to_ascii_lowercase()
    });
    let mut prev_blank = false;
    let mut pos = 0u64;
    let mut carry: Vec<u8> = Vec::new();
    let mut carry_at = 0u64;
    let mut buf = vec![0u8; BLOCK];
    // Each complete line is handled once; a block may end mid-line.
    let mut handle =
        |line_at: u64, line: &[u8], next: u64, open: &mut Option<(u64, u64)>| -> bool {
            let text = line.strip_suffix(b"\r").unwrap_or(line);
            let body = if is_envelope(text) {
                Some(next)
            } else if prev_blank
                && line_at > 0
                && opening.as_ref().is_some_and(|o| {
                    text.len() >= o.len() && text[..o.len()].eq_ignore_ascii_case(o)
                })
            {
                Some(line_at)
            } else {
                None
            };
            prev_blank = text.is_empty();
            if let Some(body) = body {
                if let Some((start, prev_body)) = open.take() {
                    count += 1;
                    // The blank line before this one isn't the message's.
                    let end = trim_blank(source, prev_body, line_at);
                    if !visit(Entry {
                        start,
                        body: prev_body,
                        end,
                    }) {
                        return false;
                    }
                }
                *open = Some((line_at, body));
            }
            true
        };
    let mut skipping = false;
    while pos < len {
        let n = match source.read_at(pos, &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let block = &buf[..n];
        let mut start = 0;
        while let Some(rel) = block[start..].iter().position(|&b| b == b'\n') {
            let end = start + rel;
            // The end of a line too long to keep: its tail is no line of its
            // own (`From x 12:34` there is text, not an envelope).
            if std::mem::take(&mut skipping) {
                start = end + 1;
                continue;
            }
            let (at, line): (u64, Vec<u8>) = if carry.is_empty() {
                (pos + start as u64, block[start..end].to_vec())
            } else {
                let mut l = std::mem::take(&mut carry);
                l.extend_from_slice(&block[start..end]);
                (carry_at, l)
            };
            if !handle(at, &line, pos + end as u64 + 1, &mut open) {
                return count;
            }
            start = end + 1;
        }
        if carry.is_empty() {
            carry_at = pos + start as u64;
        }
        // A "line" that never ends is not an envelope; keep only what an
        // envelope could still be.
        if carry.len() + (n - start) <= MAX_ENVELOPE {
            carry.extend_from_slice(&block[start..]);
        } else {
            carry.clear();
            carry_at = pos + n as u64;
            skipping = true;
        }
        pos += n as u64;
    }
    if !carry.is_empty() {
        handle(carry_at, &carry.clone(), len, &mut open);
    }
    if let Some((start, body)) = open {
        count += 1;
        let end = trim_blank(source, body, len);
        visit(Entry { start, body, end });
    }
    count
}

/// `end` moved back over the blank line that separates two messages.
fn trim_blank(source: &dyn DataSource, body: u64, end: u64) -> u64 {
    if end <= body {
        return body;
    }
    let tail_len = (end - body).min(2);
    let tail = source.read_range(end - tail_len..end).unwrap_or_default();
    let cut = if tail.ends_with(b"\r\n") {
        2
    } else if tail.ends_with(b"\n") {
        1
    } else {
        0
    };
    end - cut
}

#[cfg(test)]
mod tests;
