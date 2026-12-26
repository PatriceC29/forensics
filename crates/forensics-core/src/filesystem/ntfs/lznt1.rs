//! LZNT1 decompression -- the algorithm behind NTFS's transparent file
//! compression ("Compress this file to save disk space", `COMPRESSED`
//! attribute flag). The `ntfs` crate parses everything around it (data
//! runs, sparse padding) but never decompresses the bytes themselves; this
//! module is the missing piece, a pure byte-level codec with no dependency
//! on the crate's own types so it can be tested in isolation.
//!
//! Format (per-4096-byte "chunk", MS-FSCC-adjacent, cross-checked against
//! several independent public implementations -- ntfs-3g's `compress.c`,
//! the Linux kernel's `fs/ntfs3/lznt.c`): each chunk starts with a 2-byte
//! little-endian header --
//!
//!   * bits 0-11: `chunk_payload_size - 1`
//!   * bits 12-14: fixed signature `0b011`
//!   * bit 15: 1 if compressed, 0 if stored literally
//!
//! A header of `0x0000` marks the end of the unit (padding). A literal
//! chunk's payload is copied verbatim. A compressed chunk's payload is a
//! sequence of 8-token groups: one flag byte (LSB first) says whether each
//! of the next 8 tokens is a literal byte or a 2-byte back-reference, whose
//! length/offset bit-width split grows as the chunk's own output grows
//! (the "sliding window doubles every power of two" rule below).

/// One 4096-byte input chunk decompresses to at most this many bytes.
const CHUNK_SIZE: usize = 4096;

/// Decompresses one compression unit's worth of *stored* bytes (the
/// non-sparse portion the volume actually holds for it -- see
/// `super::read_unit_bytes`) into up to `unit_len` bytes of plain data.
/// Stops once `unit_len` bytes are produced or the stored bytes are
/// exhausted, whichever comes first -- a final, partial compression unit at
/// the end of a file legitimately decompresses to less than a full unit.
pub(super) fn decompress_unit(stored: &[u8], unit_len: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(unit_len);
    let mut pos = 0usize;
    while pos + 2 <= stored.len() && out.len() < unit_len {
        let header = u16::from_le_bytes([stored[pos], stored[pos + 1]]);
        if header == 0 {
            break; // end-of-unit padding
        }
        let payload_size = (header & 0x0FFF) as usize + 1;
        let compressed = header & 0x8000 != 0;
        pos += 2;
        let payload = stored
            .get(pos..pos + payload_size)
            .ok_or("LZNT1 chunk header claims more bytes than are stored")?;
        pos += payload_size;

        if compressed {
            decompress_chunk(payload, &mut out)?;
        } else {
            out.extend_from_slice(payload);
        }
    }
    out.truncate(unit_len);
    // A short final chunk still logically fills the rest of the unit with
    // zeros (matches how the crate's own sparse-run padding already
    // behaves for the non-compressed case).
    out.resize(unit_len, 0);
    Ok(out)
}

/// Decompresses one chunk's compressed payload, appending up to
/// [`CHUNK_SIZE`] bytes to `out`.
fn decompress_chunk(payload: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    let chunk_start = out.len();
    let mut i = 0usize;

    while i < payload.len() && out.len() - chunk_start < CHUNK_SIZE {
        let flags = payload[i];
        i += 1;

        for bit in 0..8 {
            if out.len() - chunk_start >= CHUNK_SIZE || i >= payload.len() {
                break;
            }
            if flags & (1 << bit) == 0 {
                // Literal byte.
                out.push(payload[i]);
                i += 1;
                continue;
            }

            // Back-reference: 2 bytes, little-endian, split by the current
            // output position within *this chunk*.
            let token: [u8; 2] = payload
                .get(i..i + 2)
                .and_then(|s| s.try_into().ok())
                .ok_or("LZNT1 back-reference token truncated")?;
            i += 2;
            let token = u16::from_le_bytes(token);

            let position_in_chunk = out.len() - chunk_start;
            let offset_bits = split_bits(position_in_chunk);
            let length_bits = 16 - offset_bits;
            let length = (token & ((1u16 << length_bits) - 1)) as usize + 3;
            let displacement = (token >> length_bits) as usize + 1;

            if displacement > out.len() - chunk_start {
                return Err("LZNT1 back-reference points before the start of the chunk".into());
            }
            for _ in 0..length {
                let byte = out[out.len() - displacement];
                out.push(byte);
                if out.len() - chunk_start >= CHUNK_SIZE {
                    break;
                }
            }
        }
    }

    Ok(())
}

/// The offset/length bit-width split for a back-reference token, given how
/// many bytes have already been decompressed *within the current chunk*.
/// The addressable window doubles every time the output crosses a power of
/// two, starting at 16 bytes (4 bits) and capping at 4096 (12 bits) -- so a
/// match near the start of a chunk (a small window) spends fewer bits on
/// the offset and more on the length, and vice versa near the end.
fn split_bits(position_in_chunk: usize) -> u32 {
    let mut split = 4u32;
    let mut window = position_in_chunk.saturating_sub(1);
    while window >= 0x10 {
        window >>= 1;
        split += 1;
    }
    split
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-assembles one LZNT1 chunk: a run of literal bytes, encoded
    /// uncompressed at the unit level (the simplest possible case, and
    /// exactly what a real all-incompressible chunk looks like on disk).
    #[test]
    fn a_literal_chunk_round_trips() {
        let data = b"hello world, this is not compressed at all!";
        let header = ((data.len() - 1) as u16).to_le_bytes(); // bit 15 clear = literal
        let mut stored = Vec::new();
        stored.extend_from_slice(&header);
        stored.extend_from_slice(data);

        let out = decompress_unit(&stored, data.len()).unwrap();
        assert_eq!(out, data);
    }

    /// A minimal hand-built compressed chunk: one flag byte (all literals,
    /// `0x00`) followed by 4 literal bytes -- the simplest compressed-flag
    /// case, verifiable by hand bit-for-bit.
    #[test]
    fn a_compressed_chunk_of_pure_literals_round_trips() {
        let payload = [0x00u8, b'a', b'b', b'c', b'd'];
        let header: u16 = 0x8000 | (payload.len() as u16 - 1);
        let mut stored = Vec::new();
        stored.extend_from_slice(&header.to_le_bytes());
        stored.extend_from_slice(&payload);

        let out = decompress_unit(&stored, 4).unwrap();
        assert_eq!(out, b"abcd");
    }

    /// A back-reference near the very start of the chunk (position 4, still
    /// within the smallest 16-byte window -- `split_bits(4) == 4`): 4 literal
    /// bytes "abcd" followed by one match copying all 4 of them again
    /// (length=4, displacement=4). With `offset_bits = 4`, `length_bits =
    /// 12`: `length_field = length - 3 = 1`, `offset_field = displacement -
    /// 1 = 3`, token = `(3 << 12) | 1 = 0x3001`.
    #[test]
    fn a_back_reference_repeats_earlier_bytes() {
        let mut payload = vec![0b0001_0000u8]; // tokens 0-3 literal, token 4 a match
        payload.extend_from_slice(b"abcd");
        payload.extend_from_slice(&0x3001u16.to_le_bytes());
        let header: u16 = 0x8000 | (payload.len() as u16 - 1);
        let mut stored = Vec::new();
        stored.extend_from_slice(&header.to_le_bytes());
        stored.extend_from_slice(&payload);

        let out = decompress_unit(&stored, 8).unwrap();
        assert_eq!(out, b"abcdabcd");
    }

    /// An overlapping back-reference (displacement shorter than length) is
    /// exactly how LZNT1 encodes a run of a repeated byte -- must copy byte
    /// by byte, reading bytes this same match already wrote.
    #[test]
    fn an_overlapping_back_reference_expands_a_run() {
        let mut payload = vec![0b0000_0010u8]; // token 0 literal, token 1 a match
        payload.push(b'x'); // 1 literal byte "x"
                            // Match at position 1: displacement=1, length=6.
                            // offset_bits = split_bits(1) = 4, length_bits = 12.
        let length_field = 6u16 - 3;
        let offset_field = 1u16 - 1;
        let token = (offset_field << 12) | length_field;
        payload.extend_from_slice(&token.to_le_bytes());
        let header: u16 = 0x8000 | (payload.len() as u16 - 1);
        let mut stored = Vec::new();
        stored.extend_from_slice(&header.to_le_bytes());
        stored.extend_from_slice(&payload);

        let out = decompress_unit(&stored, 7).unwrap();
        assert_eq!(out, b"xxxxxxx");
    }

    #[test]
    fn a_zero_header_ends_the_unit_and_pads_with_zeros() {
        let out = decompress_unit(&[0x00, 0x00], 5).unwrap();
        assert_eq!(out, [0, 0, 0, 0, 0]);
    }

    #[test]
    fn a_truncated_chunk_header_is_a_clean_error_not_a_panic() {
        let header: u16 = 0x8000 | 10; // claims 11 payload bytes
        let stored = header.to_le_bytes(); // but none follow
        assert!(decompress_unit(&stored, 16).is_err());
    }
}
