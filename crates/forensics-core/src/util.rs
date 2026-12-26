//! Small conversions the readers share: Apple's epoch, `%XX` escapes, UUIDs.
//! One copy each, so a fix reaches every reader (a date or an escape read from
//! evidence must never panic).

/// Seconds between 1970-01-01 and 2001-01-01, Apple's epoch (Core Data, plists,
/// `NSDate`, Safari, KnowledgeC...).
pub(crate) const APPLE_EPOCH: i64 = 978_307_200;

/// Apple seconds (since 2001) as Unix seconds; `None` for what no `i64` holds.
/// A huge value saturates `as i64` and would overflow the addition: the core is
/// built with overflow checks, so that is a panic, never a wrong date.
pub(crate) fn apple_to_unix(seconds: f64) -> Option<i64> {
    seconds
        .is_finite()
        .then(|| (seconds as i64).checked_add(APPLE_EPOCH))?
}

/// What a store writes for a date it does not know: -1, 0 or 1 (in seconds or
/// milliseconds alike). Any other value is a date, before 1970 too (a birthday).
fn unknown_time(t: i64) -> bool {
    matches!(t, -1..=1)
}

/// Unix seconds as a naive UTC `YYYY-MM-DD HH:MM:SS`; none for an unknown date
/// or one no calendar holds.
pub(crate) fn unix_seconds_text(s: i64) -> Option<String> {
    if unknown_time(s) {
        return None;
    }
    crate::dates::text(s)
}

/// The same for Unix milliseconds.
pub(crate) fn unix_millis_text(ms: i64) -> Option<String> {
    if unknown_time(ms) {
        return None;
    }
    crate::dates::text_of_millis(ms)
}

/// `%XX` undone, and `+` as a space when `plus_is_space` (a query string). The
/// hex digits are read byte by byte: slicing the text at a multi-byte character
/// after the sign would panic. Invalid escapes stay as they are.
pub(crate) fn percent_decode(s: &str, plus_is_space: bool) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' if plus_is_space => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as u8);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 16 bytes as `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` (upper case, as Apple
/// writes them).
pub(crate) fn uuid_upper(b: &[u8; 16]) -> String {
    uuid_lower(b).to_uppercase()
}

/// The canonical `8-4-4-4-12` lowercase form of a UUID stored big-endian (the
/// Unix filesystems'); fewer than 16 bytes are given as plain hex.
pub(crate) fn uuid_lower(b: &[u8]) -> String {
    let h: String = b.iter().take(16).map(|x| format!("{x:02x}")).collect();
    if h.len() < 32 {
        return h;
    }
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Snappy's raw (unframed) format: the length, then literals and copies.
pub(crate) fn snappy(input: &[u8], max: usize) -> Option<Vec<u8>> {
    let (mut length, mut shift, mut at) = (0usize, 0u32, 0usize);
    loop {
        let b = *input.get(at)?;
        at += 1;
        length |= ((b & 0x7f) as usize).checked_shl(shift)?;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 35 {
            return None;
        }
    }
    if length > max {
        return None;
    }
    let mut out = Vec::with_capacity(length);
    while at < input.len() && out.len() < length {
        let tag = input[at];
        at += 1;
        let (len, offset) = match tag & 3 {
            0 => {
                let mut n = (tag >> 2) as usize;
                if n >= 60 {
                    let extra = n - 59;
                    let bytes = input.get(at..at + extra)?;
                    at += extra;
                    n = bytes
                        .iter()
                        .rev()
                        .fold(0usize, |a, b| (a << 8) | *b as usize);
                }
                let n = n.checked_add(1)?;
                out.extend_from_slice(input.get(at..at.checked_add(n)?)?);
                at += n;
                continue;
            }
            1 => {
                let b = *input.get(at)? as usize;
                at += 1;
                (
                    4 + ((tag >> 2) & 7) as usize,
                    (((tag >> 5) as usize) << 8) | b,
                )
            }
            2 => {
                let b = input.get(at..at + 2)?;
                at += 2;
                (
                    (tag >> 2) as usize + 1,
                    u16::from_le_bytes([b[0], b[1]]) as usize,
                )
            }
            _ => {
                let b = input.get(at..at + 4)?;
                at += 4;
                (
                    (tag >> 2) as usize + 1,
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize,
                )
            }
        };
        if offset == 0 || offset > out.len() || out.len() + len > length {
            return None;
        }
        // Byte i is byte i - offset: copied a run of at most `offset` at a time,
        // each run already written when it is read (a short offset repeats).
        let mut remaining = len;
        while remaining > 0 {
            let start = out.len() - offset;
            let n = remaining.min(offset);
            out.extend_from_within(start..start + n);
            remaining -= n;
        }
    }
    (out.len() == length).then_some(out)
}

/// Bounds-checked little-endian reads over untrusted bytes: every read says
/// `None` past the end, never panics. The one copy the structure readers share
/// (`cim`, the credential and vault files).
pub(crate) struct Cursor<'a> {
    pub(crate) b: &'a [u8],
    pub(crate) at: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let v = self.b.get(self.at..end)?;
        self.at = end;
        Some(v)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Option<()> {
        self.bytes(n).map(|_| ())
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.bytes(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes(2)?.try_into().ok()?))
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }

    /// A 32-bit length of at most `cap`.
    pub(crate) fn len(&mut self, cap: usize) -> Option<usize> {
        usize::try_from(self.u32()?).ok().filter(|&n| n <= cap)
    }

    /// A field: a length of at most `cap`, then that many bytes.
    pub(crate) fn field(&mut self, cap: usize) -> Option<&'a [u8]> {
        let n = self.len(cap)?;
        self.bytes(n)
    }
}

/// Values a property list may hold once read, at most: a binary plist can name
/// one object from many places (thirty arrays each naming the next twice: four
/// billion values from 171 bytes), and the `plist` crate builds each copy.
const MAX_PLIST_VALUES: u64 = 4_000_000;

/// A property list read from `bytes` -- **the one way the crate reads one**:
/// a binary plist whose shared references would expand past
/// [`MAX_PLIST_VALUES`] is refused before anything is built.
pub(crate) fn plist_value(bytes: impl AsRef<[u8]>) -> Result<plist::Value, String> {
    let b = bytes.as_ref();
    if b.starts_with(b"bplist00") {
        bplist_size(b)?;
    }
    plist::Value::from_reader(std::io::Cursor::new(b)).map_err(|e| e.to_string())
}

/// How many values the binary plist `b` expands to (each reference counted as
/// the copy the reader makes), or why it is refused. A table that cannot be
/// read is left to the reader to refuse.
fn bplist_size(b: &[u8]) -> Result<u64, String> {
    let Some(t) = b.len().checked_sub(32).map(|at| &b[at..]) else {
        return Ok(0);
    };
    let (offset_size, ref_size) = (t[6] as usize, t[7] as usize);
    let be = |s: &[u8]| s.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x));
    let (count, top, table) = (be(&t[8..16]), be(&t[16..24]), be(&t[24..32]));
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) || count > b.len() as u64 {
        return Ok(0);
    }
    let offset_of = |i: u64| -> Option<usize> {
        let at = (table as usize).checked_add((i as usize).checked_mul(offset_size)?)?;
        usize::try_from(be(b.get(at..at + offset_size)?)).ok()
    };
    // The children (references) of object `i`, for the containers.
    let children = |i: u64| -> Option<Vec<u64>> {
        let at = offset_of(i)?;
        let marker = *b.get(at)?;
        let (kind, low) = (marker >> 4, marker & 0x0F);
        if !matches!(kind, 0xA..=0xD) {
            return Some(Vec::new());
        }
        let (mut n, mut at) = (u64::from(low), at + 1);
        if low == 0x0F {
            let int = *b.get(at)?;
            let len = 1usize << (int & 0x0F).min(3);
            n = be(b.get(at + 1..at + 1 + len)?);
            at += 1 + len;
        }
        let n = if kind == 0xD { n.checked_mul(2)? } else { n };
        if n > count.saturating_mul(2) {
            return None;
        }
        (0..n as usize)
            .map(|k| Some(be(b.get(at + k * ref_size..at + (k + 1) * ref_size)?)))
            .collect()
    };
    // Post-order without recursion: a chain of thousands of arrays is no
    // stack overflow. `None`: being counted (a cycle met is the reader's to refuse).
    let mut size: std::collections::HashMap<u64, Option<u64>> = Default::default();
    let mut stack = vec![(top, false)];
    while let Some((i, expanded)) = stack.pop() {
        if !expanded {
            if size.contains_key(&i) {
                continue;
            }
            let Some(kids) = children(i) else {
                return Ok(0);
            };
            size.insert(i, None);
            stack.push((i, true));
            stack.extend(
                kids.into_iter()
                    .filter(|k| !size.contains_key(k))
                    .map(|k| (k, false)),
            );
        } else {
            let kids = children(i).unwrap_or_default();
            let mut total: u64 = 1;
            for k in kids {
                // A cycle (a child still being counted): the reader refuses it.
                let Some(Some(s)) = size.get(&k).copied() else {
                    return Ok(0);
                };
                total = total.saturating_add(s);
            }
            if total > MAX_PLIST_VALUES {
                return Err(format!(
                    "plist: more than {MAX_PLIST_VALUES} values once its shared references are read"
                ));
            }
            size.insert(i, Some(total));
        }
    }
    Ok(size.get(&top).copied().flatten().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_dates_are_none_and_old_ones_are_kept() {
        for t in [-1, 0, 1] {
            assert_eq!(unix_millis_text(t), None);
            assert_eq!(unix_seconds_text(t), None);
        }
        assert_eq!(
            unix_millis_text(1_700_000_000_000).as_deref(),
            Some("2023-11-14 22:13:20")
        );
        // A birthday before 1970 is a date.
        assert_eq!(
            unix_millis_text(-68_169_600_000).as_deref(),
            Some("1967-11-04 00:00:00")
        );
        assert_eq!(unix_seconds_text(i64::MAX), None);
        assert_eq!(unix_millis_text(i64::MIN), None);
    }

    #[test]
    fn uuids_take_the_canonical_form_and_a_short_one_stays_hex() {
        let b: [u8; 16] = *b"\x01\x23\x45\x67\x89\xab\xcd\xef\x01\x23\x45\x67\x89\xab\xcd\xef";
        assert_eq!(uuid_lower(&b), "01234567-89ab-cdef-0123-456789abcdef");
        assert_eq!(uuid_upper(&b), "01234567-89AB-CDEF-0123-456789ABCDEF");
        assert_eq!(uuid_lower(&b[..3]), "012345");
    }

    #[test]
    fn the_shared_conversions_never_panic_on_what_evidence_holds() {
        assert_eq!(apple_to_unix(0.0), Some(APPLE_EPOCH));
        assert_eq!(apple_to_unix(1e300), None);
        assert_eq!(apple_to_unix(f64::NAN), None);
        assert_eq!(percent_decode("a%20b%zz%4", false), "a b%zz%4");
        assert_eq!(percent_decode("q=a+b%C3%A9", true), "q=a bé");
        assert_eq!(percent_decode("a+b", false), "a+b");
        assert_eq!(percent_decode("%é%", false), "%é%");
        assert_eq!(percent_decode("%4", false), "%4");
        assert_eq!(
            uuid_upper(&[0xab; 16]),
            "ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB"
        );
    }
}
