//! The protobuf wire format, read defensively: every length is checked against
//! what is left and nothing panics, whatever the bytes. Used by the readers of
//! applications' and the system's own records (WhatsApp's call logs, Android's
//! usage statistics).

/// A number read from the wire format (a base-128 varint).
pub(crate) fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f).checked_shl(7 * i)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// A value of the wire format.
pub(crate) enum Wire<'a> {
    Int(u64),
    /// A 32-bit fixed-size field (a coordinate in E7, a float's bits).
    Fixed32(u32),
    /// A 64-bit fixed-size field (a double's bits).
    Fixed64(u64),
    Bytes(&'a [u8]),
}

/// `bytes` read as a record from end to end: its fields in order (64-bit
/// fixed-size ones included). `None` when `bytes` is not such a record.
pub(crate) fn wire(bytes: &[u8]) -> Option<Vec<(u64, Wire<'_>)>> {
    let mut at = 0;
    let mut out = Vec::new();
    let skip = |at: usize, n: usize| at.checked_add(n).filter(|end| *end <= bytes.len());
    while at < bytes.len() {
        let tag = varint(bytes, &mut at)?;
        let (field, kind) = (tag >> 3, tag & 7);
        if field == 0 {
            return None;
        }
        match kind {
            0 => out.push((field, Wire::Int(varint(bytes, &mut at)?))),
            1 => {
                let end = skip(at, 8)?;
                let word = u64::from_le_bytes(bytes[at..end].try_into().ok()?);
                out.push((field, Wire::Fixed64(word)));
                at = end;
            }
            5 => {
                let end = skip(at, 4)?;
                let word = u32::from_le_bytes(bytes[at..end].try_into().ok()?);
                out.push((field, Wire::Fixed32(word)));
                at = end;
            }
            2 => {
                let len = usize::try_from(varint(bytes, &mut at)?).ok()?;
                let end = skip(at, len)?;
                out.push((field, Wire::Bytes(&bytes[at..end])));
                at = end;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// The first varint field `number` of a record read by [`wire`].
pub(crate) fn int_of(fields: &[(u64, Wire<'_>)], number: u64) -> Option<u64> {
    fields.iter().find_map(|(f, v)| match v {
        Wire::Int(i) if *f == number => Some(*i),
        _ => None,
    })
}

/// The first length-delimited field `number` of a record read by [`wire`].
pub(crate) fn bytes_of<'a>(fields: &[(u64, Wire<'a>)], number: u64) -> Option<&'a [u8]> {
    fields.iter().find_map(|(f, v)| match v {
        Wire::Bytes(b) if *f == number => Some(*b),
        _ => None,
    })
}

/// The first 32-bit fixed-size field `number` of a record read by [`wire`].
pub(crate) fn fixed32_of(fields: &[(u64, Wire<'_>)], number: u64) -> Option<u32> {
    fields.iter().find_map(|(f, v)| match v {
        Wire::Fixed32(i) if *f == number => Some(*i),
        _ => None,
    })
}

/// The first 64-bit fixed-size field `number` of a record read by [`wire`], as a double.
pub(crate) fn double_of(fields: &[(u64, Wire<'_>)], number: u64) -> Option<f64> {
    fields.iter().find_map(|(f, v)| match v {
        Wire::Fixed64(i) if *f == number => Some(f64::from_bits(*i)),
        _ => None,
    })
}
