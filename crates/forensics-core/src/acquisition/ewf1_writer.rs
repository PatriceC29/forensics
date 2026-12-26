//! A minimal, genuinely streaming EWF1 (`.E01`, "EnCase image format") writer.
//!
//! Written in-house rather than depending on `ewf-image` (audited earlier,
//! see `HISTORY.md`): that crate is byte-correct (verified against `libewf`)
//! but buffers every byte to a temp file and only compresses/writes the real
//! output during one single, uninterruptible `finish()` call at the very
//! end -- fine for a small test image, a serious problem for a real
//! multi-GB acquisition (2x temporary disk space, no progress during the
//! final pass, no way to cancel it). This writer instead streams: each
//! 32 KiB EWF chunk is compressed and appended to the destination the
//! moment it arrives, and only a small, bounded *group* of chunks (their
//! section headers) is ever pending -- so cancelling `run_copy` (already
//! checked per chunk) always leaves a small, boundedly-stale tail, never a
//! multi-GB one, and the destination file grows in near-real-time exactly
//! as the source is read.
//!
//! Format details (section layout, adler-32 coverage, chunk-table encoding,
//! per-chunk trailer) were read directly out of `ewf-image`'s own writer
//! source (a libewf-validated reference) and cross-checked against `ewf`'s
//! reader (`crates/sections.rs`/`chunk_table.rs`) so both sides of this
//! project agree bit-for-bit -- and, since matching those two Rust
//! implementations still wasn't enough to satisfy real `libewf`
//! (`ewfverify`/`ewfinfo`), against genuine `ewfacquirestream`-written
//! files too, byte for byte, until every discrepancy was gone (see
//! HISTORY.md for what each of those turned out to be: `header`/`header2`/
//! `xheader`/`xhash` all required alongside each other, not just `header`;
//! `done`'s `next` self-referential, not 0; the final chunk padded to a
//! whole sector so a declared sector count never outruns what's actually on
//! disk). Deliberately minimal beyond that: EWF1 physical only, one segment
//! (no `.E02`/`.E03` splitting yet), ASCII-only header text (no full
//! Unicode support for `header`, only `header2`'s UTF-16 dialect carries
//! non-ASCII metadata correctly).

use std::io::{self, Seek, SeekFrom, Write};

use flate2::write::ZlibEncoder;
use flate2::Compression;

/// 64 sectors * 512 bytes -- the same chunk geometry used throughout this
/// project's EWF handling this session (matches every real EWF1 file this
/// audit inspected).
const SECTORS_PER_CHUNK: u32 = 64;
const BYTES_PER_SECTOR: u32 = 512;
const CHUNK_SIZE: usize = (SECTORS_PER_CHUNK * BYTES_PER_SECTOR) as usize;

/// Chunks per table group before it's flushed to disk. 16375 is the
/// traditional EnCase/EWF1 per-table-entry convention -- not chosen for
/// streaming granularity (a smaller value flushes to disk more often), but
/// because a smaller, arbitrary threshold (1000 was tried first) produced a
/// file real `libewf` rejected (`ewfverify: FAILURE`) at the group boundary
/// despite every offset, size, and checksum in it being internally
/// consistent and correctly round-tripping through this project's own
/// reader -- while this exact value, cross-checked against a genuine
/// multi-group `ewf-image` file (also two groups, also `libewf`-verified
/// via `ewfverify: SUCCESS`), works. At 32 KiB/chunk this is ~512 MiB of
/// raw (pre-compression) data per group -- still the largest amount of
/// data this writer ever defers before it hits the destination file, and
/// still far short of "buffer the whole image", just less aggressive than
/// the original guess.
const GROUP_CHUNK_COUNT: usize = 16_375;

const SECTION_DESCRIPTOR_SIZE: usize = 76;
const VOLUME_BODY_SIZE: usize = 1052;
const EVF_SIGNATURE: [u8; 8] = [0x45, 0x56, 0x46, 0x09, 0x0d, 0x0a, 0xff, 0x00];

/// zlib/EWF adler-32 -- the checksum every EWF1 section descriptor, volume
/// body, table header, table entry array, and digest body is covered by.
/// Implemented directly (the standard, tiny algorithm) rather than pulling
/// in a dependency for ten lines of arithmetic.
fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    // The most bytes the sums take before a u32 could overflow (zlib's NMAX):
    // the modulo once per block, not once per byte.
    const NMAX: usize = 5552;
    let (mut a, mut b) = (1u32, 0u32);
    for block in data.chunks(NMAX) {
        for &byte in block {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD_ADLER;
        b %= MOD_ADLER;
    }
    (b << 16) | a
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ewf1Compression {
    None,
    Fast,
    Best,
    /// Tests only: what this writer used to do -- keep a chunk compressed
    /// even when that made it larger (and then some, to be sure of going
    /// past any reader's assumption about deflate's worst case).
    #[cfg(test)]
    FastKeepingExpansion,
}

pub struct Ewf1WriteOptions {
    pub compression: Ewf1Compression,
    pub case_number: String,
    pub evidence_number: String,
    pub examiner: String,
    pub description: String,
    pub notes: String,
    /// Copied device's make/model, already combined into one string (e.g.
    /// `"SanDisk Ultra"`) -- EWF header code `md`, `<model>` in xheader.
    pub model: String,
    /// Copied device's serial number -- EWF header code `sn`,
    /// `<serial_number>` in xheader. Empty when the OS didn't expose one.
    pub serial_number: String,
}

/// One chunk as it is stored: deflated when that makes it smaller, else as it is
/// followed by its adler-32 (`false`). `deflate` is the compressor the caller
/// keeps between chunks (made on first use), reset for each.
fn encode_chunk(
    compression: Ewf1Compression,
    plain: &[u8],
    deflate: &mut Option<flate2::Compress>,
) -> io::Result<(bool, Vec<u8>)> {
    let stored = || {
        let mut bytes = Vec::with_capacity(plain.len() + 4);
        bytes.extend_from_slice(plain);
        bytes.extend_from_slice(&adler32(plain).to_le_bytes());
        (false, bytes)
    };
    let level = match compression {
        Ewf1Compression::None => return Ok(stored()),
        Ewf1Compression::Best => Compression::best(),
        Ewf1Compression::Fast => Compression::fast(),
        #[cfg(test)]
        Ewf1Compression::FastKeepingExpansion => {
            let mut encoder =
                ZlibEncoder::new(Vec::with_capacity(plain.len()), Compression::fast());
            encoder.write_all(plain)?;
            let mut bytes = encoder.finish()?;
            bytes.extend_from_slice(&[0u8; 2048]);
            return Ok((true, bytes));
        }
    };
    let deflate = deflate.get_or_insert_with(|| flate2::Compress::new(level, true));
    deflate.reset();
    // Room for less than the chunk itself: deflate that does not end within it
    // would not save anything. Incompressible data (already compressed,
    // encrypted, random) is stored as it is, like libewf does -- a chunk never
    // takes more than its own size (plus the checksum) and no reader has to
    // guess how much a compressed chunk may grow.
    let mut out = Vec::with_capacity(plain.len().saturating_sub(1));
    let status = deflate
        .compress_vec(plain, &mut out, flate2::FlushCompress::Finish)
        .map_err(io::Error::other)?;
    Ok(if status == flate2::Status::StreamEnd {
        (true, out)
    } else {
        stored()
    })
}

/// [`encode_chunk`] over every chunk of `chunks` (a whole number of them), on as
/// many threads as there are cores: deflate is what an acquisition waits on.
fn encode_chunks(compression: Ewf1Compression, chunks: &[u8]) -> io::Result<Vec<(bool, Vec<u8>)>> {
    let pieces: Vec<&[u8]> = chunks.chunks(CHUNK_SIZE).collect();
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(pieces.len());
    if threads <= 1 || compression == Ewf1Compression::None {
        let mut deflate = None;
        return pieces
            .iter()
            .map(|p| encode_chunk(compression, p, &mut deflate))
            .collect();
    }
    let per = pieces.len().div_ceil(threads);
    std::thread::scope(|scope| {
        let workers: Vec<_> = pieces
            .chunks(per)
            .map(|group| {
                scope.spawn(move || {
                    let mut deflate = None;
                    group
                        .iter()
                        .map(|p| encode_chunk(compression, p, &mut deflate))
                        .collect::<io::Result<Vec<_>>>()
                })
            })
            .collect();
        let mut all = Vec::with_capacity(pieces.len());
        for worker in workers {
            all.extend(
                worker
                    .join()
                    .map_err(|_| io::Error::other("compression thread panicked"))??,
            );
        }
        Ok(all)
    })
}

/// A section descriptor's 76 bytes, ready to write: type + next + size +
/// zero padding + trailing adler-32 over the first 72 bytes.
fn section_descriptor(section_type: &[u8], next: u64, size: u64) -> [u8; SECTION_DESCRIPTOR_SIZE] {
    let mut desc = [0u8; SECTION_DESCRIPTOR_SIZE];
    desc[..section_type.len()].copy_from_slice(section_type);
    desc[16..24].copy_from_slice(&next.to_le_bytes());
    desc[24..32].copy_from_slice(&size.to_le_bytes());
    let checksum = adler32(&desc[..SECTION_DESCRIPTOR_SIZE - 4]);
    desc[SECTION_DESCRIPTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    desc
}

/// One EWF1 chunk table group in progress: the chunks written so far into
/// the sectors section currently open, and where that section's descriptor
/// (already written with placeholder next/size) needs patching once the
/// group closes.
struct OpenGroup {
    sectors_desc_offset: u64,
    sectors_body_offset: u64,
    entries: Vec<(bool, u32)>,
    bytes_written: u64,
}

pub struct Ewf1Writer<W: Write + Seek> {
    dest: W,
    compression: Ewf1Compression,
    current_offset: u64,
    /// Bytes accumulated toward the next full 32 KiB EWF chunk -- `Write`
    /// calls arrive in whatever sizes the caller uses (8 MiB from
    /// `acquisition::run_copy`), not aligned to EWF's own chunk size.
    pending: Vec<u8>,
    total_chunks: u64,
    total_bytes: u64,
    volume_body_offset: u64,
    group: Option<OpenGroup>,
    /// Chunks per table group -- [`GROUP_CHUNK_COUNT`] in production;
    /// overridden smaller only by tests exercising the group-boundary
    /// machinery itself, so they don't each need a real ~512 MiB payload.
    group_chunk_count: usize,
}

impl<W: Write + Seek> Ewf1Writer<W> {
    /// Writes the file header, `header`, and `volume` sections (the last
    /// with placeholder chunk/sector counts, patched at [`Self::finish`]
    /// once the real total is known -- correct whether the acquisition
    /// completes normally or is cancelled partway through).
    pub fn create(dest: W, options: &Ewf1WriteOptions) -> io::Result<Self> {
        Self::create_with_group_size(dest, options, GROUP_CHUNK_COUNT)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn create_with_group_size(
        mut dest: W,
        options: &Ewf1WriteOptions,
        group_chunk_count: usize,
    ) -> io::Result<Self> {
        let mut offset = 0u64;

        dest.write_all(&EVF_SIGNATURE)?;
        dest.write_all(&[0x01])?;
        dest.write_all(&1u16.to_le_bytes())?;
        dest.write_all(&0u16.to_le_bytes())?;
        offset += 13;

        // header + header2 + xheader together, matching the section triple
        // every real EWF1 writer this project has cross-checked against
        // libewf actually emits (verified via `ewfverify`/`ewfinfo`, see
        // HISTORY.md) -- `header` alone is a rarer, less-tested dialect
        // libewf flagged as "corrupted" even though every checksum and
        // offset in it was valid.
        let header_body = header_section_body(options)?;
        let header_desc_offset = offset;
        let header2_desc_offset =
            header_desc_offset + SECTION_DESCRIPTOR_SIZE as u64 + header_body.len() as u64;
        dest.write_all(&section_descriptor(
            b"header",
            header2_desc_offset,
            SECTION_DESCRIPTOR_SIZE as u64 + header_body.len() as u64,
        ))?;
        dest.write_all(&header_body)?;

        let header2_body = header2_section_body(options)?;
        let xheader_desc_offset =
            header2_desc_offset + SECTION_DESCRIPTOR_SIZE as u64 + header2_body.len() as u64;
        dest.write_all(&section_descriptor(
            b"header2",
            xheader_desc_offset,
            SECTION_DESCRIPTOR_SIZE as u64 + header2_body.len() as u64,
        ))?;
        dest.write_all(&header2_body)?;

        let xheader_body = xheader_section_body(options)?;
        let volume_desc_offset =
            xheader_desc_offset + SECTION_DESCRIPTOR_SIZE as u64 + xheader_body.len() as u64;
        dest.write_all(&section_descriptor(
            b"xheader",
            volume_desc_offset,
            SECTION_DESCRIPTOR_SIZE as u64 + xheader_body.len() as u64,
        ))?;
        dest.write_all(&xheader_body)?;
        offset = volume_desc_offset;

        let volume_body_offset = offset + SECTION_DESCRIPTOR_SIZE as u64;
        let after_volume_offset = volume_body_offset + VOLUME_BODY_SIZE as u64;
        dest.write_all(&section_descriptor(
            b"volume",
            after_volume_offset,
            SECTION_DESCRIPTOR_SIZE as u64 + VOLUME_BODY_SIZE as u64,
        ))?;
        dest.write_all(&volume_body(0, 0))?;
        offset = after_volume_offset;

        Ok(Self {
            dest,
            compression: options.compression,
            current_offset: offset,
            pending: Vec::with_capacity(CHUNK_SIZE),
            total_chunks: 0,
            total_bytes: 0,
            volume_body_offset,
            group: None,
            group_chunk_count,
        })
    }

    fn open_group_if_needed(&mut self) -> io::Result<()> {
        if self.group.is_some() {
            return Ok(());
        }
        let sectors_desc_offset = self.current_offset;
        // Placeholder: real next/size get patched in once this group's
        // total size is known (close_group). The descriptor's own byte
        // *length* never changes, so overwriting it in place later is safe.
        self.dest.write_all(&section_descriptor(b"sectors", 0, 0))?;
        self.current_offset += SECTION_DESCRIPTOR_SIZE as u64;
        self.group = Some(OpenGroup {
            sectors_desc_offset,
            sectors_body_offset: self.current_offset,
            entries: Vec::with_capacity(self.group_chunk_count),
            bytes_written: 0,
        });
        Ok(())
    }

    fn emit_chunk(&mut self, plain: &[u8]) -> io::Result<()> {
        let (compressed, encoded) = encode_chunk(self.compression, plain, &mut None)?;
        self.append(compressed, &encoded)
    }

    /// Writes one chunk already encoded ([`encode_chunk`]).
    fn append(&mut self, compressed: bool, encoded: &[u8]) -> io::Result<()> {
        self.open_group_if_needed()?;
        let group = self.group.as_mut().expect("just opened above");
        let rel_offset = u32::try_from(group.bytes_written).map_err(|_| {
            io::Error::other("EWF1 writer group exceeded 2 GiB -- lower GROUP_CHUNK_COUNT")
        })?;
        group.entries.push((compressed, rel_offset));
        self.dest.write_all(encoded)?;
        let len = encoded.len() as u64;
        group.bytes_written += len;
        self.current_offset += len;
        self.total_chunks += 1;

        if self.group.as_ref().expect("just used above").entries.len() >= self.group_chunk_count {
            self.close_group()?;
        }
        Ok(())
    }

    /// Flushes the in-progress table group (if any): patches the sectors
    /// section's now-known size back in (the one seek this writer ever
    /// does), then appends `table` and `table2`. A no-op if no chunk has
    /// been written since the last close.
    fn close_group(&mut self) -> io::Result<()> {
        let Some(group) = self.group.take() else {
            return Ok(());
        };
        let table_offset = self.current_offset;
        let sectors_section_size = table_offset - group.sectors_desc_offset;

        self.dest.seek(SeekFrom::Start(group.sectors_desc_offset))?;
        self.dest.write_all(&section_descriptor(
            b"sectors",
            table_offset,
            sectors_section_size,
        ))?;
        self.dest.seek(SeekFrom::Start(table_offset))?;

        let table_body = table_section_body(&group.entries, group.sectors_body_offset);
        let table2_offset = table_offset + SECTION_DESCRIPTOR_SIZE as u64 + table_body.len() as u64;
        self.dest.write_all(&section_descriptor(
            b"table",
            table2_offset,
            SECTION_DESCRIPTOR_SIZE as u64 + table_body.len() as u64,
        ))?;
        self.dest.write_all(&table_body)?;

        let after_table2_offset =
            table2_offset + SECTION_DESCRIPTOR_SIZE as u64 + table_body.len() as u64;
        self.dest.write_all(&section_descriptor(
            b"table2",
            after_table2_offset,
            SECTION_DESCRIPTOR_SIZE as u64 + table_body.len() as u64,
        ))?;
        self.dest.write_all(&table_body)?;

        self.current_offset = after_table2_offset;
        Ok(())
    }

    /// Flushes any partial final chunk, closes the last table group, patches
    /// the volume section with the real (possibly cancellation-shortened)
    /// chunk/sector counts, and writes `digest`/`done`. Consumes `self` and
    /// returns the inner writer.
    pub fn finish(mut self, md5: Option<[u8; 16]>, sha1: Option<[u8; 20]>) -> io::Result<W> {
        if !self.pending.is_empty() {
            // The volume section can only declare a whole number of
            // sectors, so pad the final partial chunk's plaintext up to a
            // full sector -- otherwise the declared media size (rounded up
            // to the next sector) would exceed what's actually recoverable
            // from the last chunk's real on-disk bytes. A real device's
            // reported length is always already sector-aligned, so this is
            // a no-op there; it only matters for a `Write` caller (or a
            // test) whose input isn't a multiple of 512.
            let sector = BYTES_PER_SECTOR as usize;
            let padded_len = self.pending.len().div_ceil(sector) * sector;
            self.pending.resize(padded_len, 0);
            let plain = std::mem::take(&mut self.pending);
            self.emit_chunk(&plain)?;
        }
        self.close_group()?;

        let sector_count = self.total_bytes.div_ceil(u64::from(BYTES_PER_SECTOR));
        self.dest.seek(SeekFrom::Start(self.volume_body_offset))?;
        self.dest
            .write_all(&volume_body(self.total_chunks as u32, sector_count))?;
        self.dest.seek(SeekFrom::Start(self.current_offset))?;

        if md5.is_some() || sha1.is_some() {
            let digest_offset = self.current_offset;
            let xhash_offset = digest_offset + SECTION_DESCRIPTOR_SIZE as u64 + 80;
            self.dest.write_all(&section_descriptor(
                b"digest",
                xhash_offset,
                SECTION_DESCRIPTOR_SIZE as u64 + 80,
            ))?;
            self.dest.write_all(&digest_body(md5, sha1))?;

            let xhash_body = xhash_section_body(md5, sha1)?;
            let done_offset =
                xhash_offset + SECTION_DESCRIPTOR_SIZE as u64 + xhash_body.len() as u64;
            self.dest.write_all(&section_descriptor(
                b"xhash",
                done_offset,
                SECTION_DESCRIPTOR_SIZE as u64 + xhash_body.len() as u64,
            ))?;
            self.dest.write_all(&xhash_body)?;
            self.current_offset = done_offset;
        }

        // `next` is self-referential (its own offset), not 0 -- confirmed
        // against both a genuine libewf-written file and ewf-image's own
        // output; a real reader tolerates 0 as "end of chain" too (this
        // project's own `ewf` included), but libewf's own writer/validator
        // apparently expects the self-reference specifically.
        let done_offset = self.current_offset;
        self.dest.write_all(&section_descriptor(
            b"done",
            done_offset,
            SECTION_DESCRIPTOR_SIZE as u64,
        ))?;
        self.dest.flush()?;
        Ok(self.dest)
    }
}

impl<W: Write + Seek> Write for Ewf1Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.total_bytes += buf.len() as u64;
        let mut rest = buf;
        if !self.pending.is_empty() {
            let need = CHUNK_SIZE - self.pending.len();
            let take = need.min(rest.len());
            self.pending.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.pending.len() == CHUNK_SIZE {
                let chunk = std::mem::take(&mut self.pending);
                self.emit_chunk(&chunk)?;
            }
        }
        let whole = rest.len() / CHUNK_SIZE * CHUNK_SIZE;
        if whole > 0 {
            let (chunks, tail) = rest.split_at(whole);
            for (compressed, encoded) in encode_chunks(self.compression, chunks)? {
                self.append(compressed, &encoded)?;
            }
            rest = tail;
        }
        if !rest.is_empty() {
            self.pending.extend_from_slice(rest);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.dest.flush()
    }
}

fn volume_body(chunk_count: u32, sector_count: u64) -> [u8; VOLUME_BODY_SIZE] {
    let mut body = [0u8; VOLUME_BODY_SIZE];
    body[0] = 0x01; // media_type: fixed disk
    body[4..8].copy_from_slice(&chunk_count.to_le_bytes());
    body[8..12].copy_from_slice(&SECTORS_PER_CHUNK.to_le_bytes());
    body[12..16].copy_from_slice(&BYTES_PER_SECTOR.to_le_bytes());
    body[16..24].copy_from_slice(&sector_count.to_le_bytes());
    body[36] = 0x03; // media_flags: media (0x01) | physical (0x02)
    let checksum = adler32(&body[..VOLUME_BODY_SIZE - 4]);
    body[VOLUME_BODY_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    body
}

fn table_section_body(entries: &[(bool, u32)], base_offset: u64) -> Vec<u8> {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    header[8..16].copy_from_slice(&base_offset.to_le_bytes());
    let header_checksum = adler32(&header[..20]);
    header[20..24].copy_from_slice(&header_checksum.to_le_bytes());

    let mut body = Vec::with_capacity(24 + entries.len() * 4 + 4);
    body.extend_from_slice(&header);
    let entries_start = body.len();
    for &(compressed, rel_offset) in entries {
        let raw = rel_offset | if compressed { 0x8000_0000 } else { 0 };
        body.extend_from_slice(&raw.to_le_bytes());
    }
    let entries_checksum = adler32(&body[entries_start..]);
    body.extend_from_slice(&entries_checksum.to_le_bytes());
    body
}

fn digest_body(md5: Option<[u8; 16]>, sha1: Option<[u8; 20]>) -> [u8; 80] {
    let mut body = [0u8; 80];
    if let Some(md5) = md5 {
        body[..16].copy_from_slice(&md5);
    }
    if let Some(sha1) = sha1 {
        body[16..36].copy_from_slice(&sha1);
    }
    let checksum = adler32(&body[..76]);
    body[76..].copy_from_slice(&checksum.to_le_bytes());
    body
}

/// ASCII-only (the plain `header` section's own encoding; full Unicode
/// would need the `header2`/`xheader` dialects this writer doesn't emit --
/// see the module doc comment). Non-ASCII input is replaced with `?` rather
/// than corrupting the fixed-width text layout.
fn sanitize_header_field(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if matches!(ch, '\t' | '\n' | '\r') {
                ' '
            } else if ch.is_ascii() {
                ch
            } else {
                '?'
            }
        })
        .collect()
}

fn header_text(options: &Ewf1WriteOptions) -> String {
    let fields: [(&str, &str); 7] = [
        ("c", &options.case_number),
        ("n", &options.evidence_number),
        ("a", &options.description),
        ("e", &options.examiner),
        ("t", &options.notes),
        ("md", &options.model),
        ("sn", &options.serial_number),
    ];
    let mut codes = Vec::new();
    let mut values = Vec::new();
    for (code, value) in fields {
        if value.is_empty() {
            continue;
        }
        codes.push(code.to_string());
        values.push(sanitize_header_field(value));
    }
    format!("1\nmain\n{}\n{}\n", codes.join("\t"), values.join("\t"))
}

fn header_section_body(options: &Ewf1WriteOptions) -> io::Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(header_text(options).as_bytes())?;
    encoder.finish()
}

/// Same fields as [`header_section_body`], UTF-16LE instead of single-byte
/// ASCII -- the dialect libewf associates with "EnCase 5" detection. See
/// the module doc comment and `Ewf1Writer::create`'s own comment for why
/// this project emits it alongside the plain `header`.
fn header2_section_body(options: &Ewf1WriteOptions) -> io::Result<Vec<u8>> {
    let text = header_text(options);
    let utf16le: Vec<u8> = text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&utf16le)?;
    encoder.finish()
}

/// The same fields again, as the XML dialect (`xheader`) modern tools also
/// expect alongside `header`/`header2`.
fn xheader_section_body(options: &Ewf1WriteOptions) -> io::Result<Vec<u8>> {
    fn escape(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }
    let fields: [(&str, &str); 7] = [
        ("case_number", &options.case_number),
        ("description", &options.description),
        ("examiner_name", &options.examiner),
        ("evidence_number", &options.evidence_number),
        ("notes", &options.notes),
        ("model", &options.model),
        ("serial_number", &options.serial_number),
    ];
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xheader>\n");
    for (tag, value) in fields {
        if value.is_empty() {
            continue;
        }
        xml.push_str(&format!("\t<{tag}>{}</{tag}>\n", escape(value)));
    }
    xml.push_str("</xheader>\n\n");

    // UTF-8 BOM: real EWF1 writers prefix xheader/xhash XML with one.
    let mut payload = vec![0xef, 0xbb, 0xbf];
    payload.extend_from_slice(xml.as_bytes());
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&payload)?;
    encoder.finish()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// MD5/SHA-1 as XML, mirroring `digest` (binary) in the more modern dialect
/// some tools expect alongside it.
fn xhash_section_body(md5: Option<[u8; 16]>, sha1: Option<[u8; 20]>) -> io::Result<Vec<u8>> {
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xhash>\n");
    if let Some(md5) = md5 {
        xml.push_str(&format!("\t<md5>{}</md5>\n", hex_lower(&md5)));
    }
    if let Some(sha1) = sha1 {
        xml.push_str(&format!("\t<sha1>{}</sha1>\n", hex_lower(&sha1)));
    }
    xml.push_str("</xhash>\n\n");

    let mut payload = vec![0xef, 0xbb, 0xbf];
    payload.extend_from_slice(xml.as_bytes());
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&payload)?;
    encoder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn write_image(data: &[u8], compression: Ewf1Compression) -> Vec<u8> {
        write_image_with_group_size(data, compression, GROUP_CHUNK_COUNT)
    }

    fn write_image_with_group_size(
        data: &[u8],
        compression: Ewf1Compression,
        group_chunk_count: usize,
    ) -> Vec<u8> {
        let options = Ewf1WriteOptions {
            compression,
            case_number: "AUDIT-1".to_string(),
            evidence_number: "EV-1".to_string(),
            examiner: "audit".to_string(),
            description: "desc".to_string(),
            notes: "notes".to_string(),
            model: "SanDisk Ultra".to_string(),
            serial_number: "SN0123456789".to_string(),
        };
        let mut writer = Ewf1Writer::create_with_group_size(
            Cursor::new(Vec::new()),
            &options,
            group_chunk_count,
        )
        .unwrap();
        writer.write_all(data).unwrap();
        let md5: [u8; 16] = md5_of(data);
        let sha1: [u8; 20] = sha1_of(data);
        writer.finish(Some(md5), Some(sha1)).unwrap().into_inner()
    }

    /// High-entropy bytes (xorshift): nothing for deflate to find.
    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// Incompressible data is stored raw: the image is no larger than the
    /// data plus a small fixed overhead and one checksum per chunk, where
    /// forcing it through deflate used to add several percent (a 32 KiB
    /// chunk took 34.5 KiB on a real disk image).
    #[test]
    fn incompressible_data_is_stored_not_expanded() {
        let data = noise(64 * CHUNK_SIZE);
        let image = write_image(&data, Ewf1Compression::Fast);
        assert!(
            image.len() < data.len() + 64 * 8 + 16 * 1024,
            "{} bytes for {} of noise",
            image.len(),
            data.len()
        );
        assert_round_trips(image, &data);
    }

    /// Images written before that fix hold compressed chunks larger than
    /// their own size: still read back whole, whatever the chunk's place in
    /// its table (the last one of a table is sized from the section's end,
    /// where a reader once cut it at deflate's worst case and left zeros).
    #[test]
    fn chunks_expanded_by_deflate_are_still_read_whole() {
        let data = noise(40 * CHUNK_SIZE);
        let image = write_image_with_group_size(&data, Ewf1Compression::FastKeepingExpansion, 4);
        assert_round_trips(image, &data);
    }

    fn md5_of(data: &[u8]) -> [u8; 16] {
        use crate::hash::{HashAlgorithm, Md5Algo};
        let mut h = Md5Algo.new_hasher();
        h.update(data);
        let hex = h.finalize_hex();
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    fn sha1_of(data: &[u8]) -> [u8; 20] {
        use crate::hash::{HashAlgorithm, Sha1Algo};
        let mut h = Sha1Algo.new_hasher();
        h.update(data);
        let hex = h.finalize_hex();
        let mut out = [0u8; 20];
        for i in 0..20 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    /// Reads back with `ewf` -- the independent, already-trusted reader this
    /// project depends on -- rather than any logic of our own, so this is a
    /// real cross-implementation check.
    fn round_trip(data: &[u8], compression: Ewf1Compression) {
        assert_round_trips(write_image(data, compression), data);
    }

    fn assert_round_trips(bytes: Vec<u8>, data: &[u8]) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.E01");
        std::fs::write(&path, &bytes).unwrap();

        let reader = ewf::EwfReader::open(&path).unwrap();
        // Real devices are always sector-aligned, so this padding never
        // bites the real acquisition path -- but arbitrary test data isn't,
        // and the volume section can only declare a whole number of
        // sectors. Compare the real prefix, then confirm the pad is zeros.
        assert!(reader.total_size() >= data.len() as u64);
        let padded_len = reader.total_size() as usize;
        let mut round_tripped = vec![0u8; padded_len];
        let mut off = 0usize;
        while off < round_tripped.len() {
            let n = reader
                .read_at(&mut round_tripped[off..], off as u64)
                .unwrap();
            assert!(n > 0, "short read at {off}");
            off += n;
        }
        assert_eq!(round_tripped[..data.len()], data[..]);
        assert!(round_tripped[data.len()..].iter().all(|&b| b == 0));
    }

    /// Chunks compressed on several threads, compressible and not mixed, come
    /// back in their order.
    #[test]
    fn chunks_compressed_on_several_threads_keep_their_order() {
        let mut data = Vec::new();
        for i in 0..40usize {
            if i % 3 == 0 {
                data.extend(noise(CHUNK_SIZE).into_iter().map(|b| b ^ i as u8));
            } else {
                data.extend((0..CHUNK_SIZE).map(|j| ((i * 7 + j) % 13) as u8));
            }
        }
        data.extend(noise(1000));
        round_trip(&data, Ewf1Compression::Fast);
        round_trip(&data, Ewf1Compression::Best);
    }

    /// The modulo once per block gives what the modulo once per byte gives,
    /// including at the block's edges and with the largest bytes.
    #[test]
    fn adler32_by_blocks_is_adler32() {
        let reference = |data: &[u8]| {
            let (mut a, mut b) = (1u32, 0u32);
            for &byte in data {
                a = (a + u32::from(byte)) % 65521;
                b = (b + a) % 65521;
            }
            (b << 16) | a
        };
        for len in [0, 1, 5551, 5552, 5553, 11104, 100_000] {
            let ones = vec![0xFFu8; len];
            assert_eq!(adler32(&ones), reference(&ones), "0xFF x {len}");
            let n = noise(len);
            assert_eq!(adler32(&n), reference(&n), "noise x {len}");
        }
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn round_trips_uncompressed_multi_chunk_data() {
        let data: Vec<u8> = (0..CHUNK_SIZE * 3 + 777).map(|i| (i % 251) as u8).collect();
        round_trip(&data, Ewf1Compression::None);
    }

    #[test]
    fn round_trips_compressed_multi_chunk_data() {
        let data: Vec<u8> = (0..CHUNK_SIZE * 3 + 777).map(|i| (i % 251) as u8).collect();
        round_trip(&data, Ewf1Compression::Fast);
        round_trip(&data, Ewf1Compression::Best);
    }

    /// Small enough that a "2 groups + partial chunk" test payload is a few
    /// hundred KB instead of ~1 GiB, while still exercising the exact same
    /// close-group-and-reopen code path `GROUP_CHUNK_COUNT` does in
    /// production.
    const TEST_GROUP_CHUNK_COUNT: usize = 5;

    #[test]
    fn round_trips_data_spanning_multiple_groups() {
        // 2 groups' worth of chunks plus a partial final chunk, all in one
        // image -- exercises the group-close-and-reopen path this writer
        // adds on top of a single sectors/table/table2 cycle.
        let data: Vec<u8> = (0..CHUNK_SIZE * (TEST_GROUP_CHUNK_COUNT * 2 + 3) + 100)
            .map(|i| ((i * 7) % 253) as u8)
            .collect();
        let bytes =
            write_image_with_group_size(&data, Ewf1Compression::Fast, TEST_GROUP_CHUNK_COUNT);
        assert_round_trips(bytes, &data);
    }

    #[test]
    fn round_trips_empty_source() {
        round_trip(&[], Ewf1Compression::None);
    }

    #[test]
    fn round_trips_data_smaller_than_one_chunk() {
        round_trip(b"hello world", Ewf1Compression::None);
        round_trip(b"hello world", Ewf1Compression::Fast);
    }

    #[test]
    fn stored_hashes_match_what_was_written() {
        let data = b"the quick brown fox jumps over the lazy dog".to_vec();
        let bytes = write_image(&data, Ewf1Compression::None);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.E01");
        std::fs::write(&path, &bytes).unwrap();
        let reader = ewf::EwfReader::open(&path).unwrap();
        let stored = reader.stored_hashes();
        assert_eq!(stored.md5, Some(md5_of(&data)));
        assert_eq!(stored.sha1, Some(sha1_of(&data)));
    }

    #[test]
    fn writes_in_near_real_time_not_all_at_the_end() {
        // The whole point of this writer: streamed data should already be
        // on disk well before finish() is called, not deferred to one giant
        // final pass. One full group (well under 2 GB) should already have
        // grown the destination file substantially past the header/volume.
        let data = vec![0xABu8; CHUNK_SIZE * (TEST_GROUP_CHUNK_COUNT + 1)];
        let options = Ewf1WriteOptions {
            compression: Ewf1Compression::None,
            case_number: String::new(),
            evidence_number: String::new(),
            examiner: String::new(),
            description: String::new(),
            notes: String::new(),
            model: String::new(),
            serial_number: String::new(),
        };
        let mut writer = Ewf1Writer::create_with_group_size(
            Cursor::new(Vec::new()),
            &options,
            TEST_GROUP_CHUNK_COUNT,
        )
        .unwrap();
        writer.write_all(&data).unwrap();
        // Before finish() is ever called: the first full group must already
        // be sitting in the destination buffer.
        let bytes_before_finish = writer.dest.get_ref().len();
        assert!(
            bytes_before_finish > CHUNK_SIZE * TEST_GROUP_CHUNK_COUNT,
            "expected the first group to already be flushed, got {bytes_before_finish} bytes before finish()"
        );
        writer.finish(None, None).unwrap();
    }
}
