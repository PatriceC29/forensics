//! Extraction into one archive instead of a folder: ZIP (deflate, ZIP64
//! past 4 GiB or 65 535 entries) written here, 7z (LZMA2) through
//! `sevenz-rust2`'s writer. Names keep the folder layout's (`/`-separated);
//! timestamps go in the format's own fields -- ZIP: the DOS time (local),
//! the NTFS extra field (creation/modification/access to 100 ns) and the
//! Info-ZIP extended timestamp (Unix tools); 7z: its three dates.
//!
//! An entry that fails (cancellation, a write error) is cut off the end of
//! the archive before the next one, so what was added before stays a valid
//! archive once [`ArchiveSink::finish`] runs.
//!
//! **Compression runs on the callers' threads** for files up to
//! [`PREPARE_MAX`] ([`ArchiveKind::prepare`], in memory, with a bounded
//! LZMA2 dictionary), and only the
//! append ([`ArchiveSink::push`]) holds the writer; larger files stream
//! through it ([`ArchiveSink::add_file`]). A prepared ZIP entry that deflate
//! doesn't shrink (a JPEG, a ZIP) is stored as is; 7z's LZMA2 dictionary is
//! sized to the file, not 8 MiB for every small one.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{copy_error, Copied, CopyReader};
use crate::datasource::DataSource;
use crate::dates;
use crate::error::ForensicsError;
use crate::hash::HashAlgorithm;
use crate::job::CancellationToken;

/// A file's times: created, modified, accessed.
pub type Times = [Option<SystemTime>; 3];

/// Files up to this size are compressed in memory by the calling thread.
pub const PREPARE_MAX: u64 = 8 << 20;
/// LZMA2's dictionary at most, for a file compressed beside others (its
/// BT4 match finder takes ~11x the dictionary: 25 MB per worker) or alone
/// through the writer.
const PREPARED_DICT_MAX: u64 = 2 << 20;
const STREAMED_DICT_MAX: u64 = 16 << 20;

/// An entry compressed away from the writer, waiting to be appended.
pub struct Prepared(Body);

enum Body {
    Zip(ZipEntry, Vec<u8>),
    SevenZ(sevenz_rust2::PreparedBlock),
    SevenZEmpty(sevenz_rust2::ArchiveEntry),
}

/// LZMA2 at 7-Zip's "normal" level, its dictionary no larger than the file
/// (nor `max`).
fn seven_methods(size: u64, max: u64) -> Vec<sevenz_rust2::EncoderConfiguration> {
    let mut options = sevenz_rust2::encoder_options::Lzma2Options::from_level(5);
    let dict = size.next_power_of_two().clamp(1 << 16, max) as u32;
    options.set_dictionary_size(dict);
    vec![options.into()]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    SevenZ,
}

impl ArchiveKind {
    /// `zip` or `7z`; anything else is a folder (`None`).
    pub fn parse(s: &str) -> Option<ArchiveKind> {
        match s {
            "zip" => Some(ArchiveKind::Zip),
            "7z" => Some(ArchiveKind::SevenZ),
            _ => None,
        }
    }

    /// Reads and compresses `source` (at most [`PREPARE_MAX`]) as file
    /// `name`, digesting it, for [`ArchiveSink::push`].
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        self,
        name: &str,
        source: &dyn DataSource,
        times: Times,
        algorithms: &[&dyn HashAlgorithm],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> Result<(Prepared, Copied), ForensicsError> {
        let mut reader = CopyReader::new(source, algorithms, cancel, on_bytes);
        let mut raw = Vec::with_capacity(source.len().min(PREPARE_MAX) as usize);
        reader
            .by_ref()
            .take(PREPARE_MAX + 1)
            .read_to_end(&mut raw)
            .map_err(|e| copy_error(e, cancel))?;
        if raw.len() as u64 > PREPARE_MAX {
            return Err(ForensicsError::Unsupported(
                "file too large to prepare".into(),
            ));
        }
        let body = match self {
            ArchiveKind::Zip => {
                let mut crc = crc32fast::Hasher::new();
                crc.update(&raw);
                let mut deflated = Vec::new();
                if !raw.is_empty() {
                    let mut enc = flate2::write::DeflateEncoder::new(
                        &mut deflated,
                        flate2::Compression::default(),
                    );
                    enc.write_all(&raw)?;
                    enc.finish()?;
                }
                let stored = deflated.len() >= raw.len();
                let entry = ZipEntry {
                    name: name.to_string(),
                    crc: crc.finalize(),
                    compressed: if stored { raw.len() } else { deflated.len() } as u64,
                    size: raw.len() as u64,
                    offset: 0,
                    method: if stored { 0 } else { 8 },
                    dos: dos_time(times[1]),
                    times,
                    dir: false,
                    zip64: false,
                };
                Body::Zip(entry, if stored { raw } else { deflated })
            }
            ArchiveKind::SevenZ => {
                let entry = seven_entry(sevenz_rust2::ArchiveEntry::new_file(name), times);
                if raw.is_empty() {
                    Body::SevenZEmpty(entry)
                } else {
                    let methods =
                        std::sync::Arc::new(seven_methods(raw.len() as u64, PREPARED_DICT_MAX));
                    let block = sevenz_rust2::prepare_block(
                        methods,
                        vec![entry],
                        vec![sevenz_rust2::SourceReader::new(raw.as_slice())],
                    )
                    .map_err(seven_error)?;
                    Body::SevenZ(block)
                }
            }
        };
        Ok((Prepared(body), reader.done()))
    }
}

/// An archive being written, one entry at a time.
pub struct ArchiveSink {
    inner: Inner,
}

enum Inner {
    Zip(ZipWriter),
    SevenZ {
        writer: sevenz_rust2::ArchiveWriter<File>,
        /// The same open file (same position): where an entry started, to
        /// cut a failed one off.
        file: File,
    },
}

impl ArchiveSink {
    /// A new archive at `path` -- never over an existing file.
    pub fn create(path: &Path, kind: ArchiveKind) -> Result<ArchiveSink, ForensicsError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        let inner = match kind {
            ArchiveKind::Zip => Inner::Zip(ZipWriter {
                out: BufWriter::with_capacity(1 << 20, file),
                entries: Vec::new(),
            }),
            ArchiveKind::SevenZ => {
                let clone = file.try_clone()?;
                let writer = sevenz_rust2::ArchiveWriter::new(file).map_err(seven_error)?;
                Inner::SevenZ {
                    writer,
                    file: clone,
                }
            }
        };
        Ok(ArchiveSink { inner })
    }

    /// Adds `source` as file `name`, digesting what it reads.
    #[allow(clippy::too_many_arguments)]
    pub fn add_file(
        &mut self,
        name: &str,
        source: &dyn DataSource,
        times: Times,
        algorithms: &[&dyn HashAlgorithm],
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> Result<Copied, ForensicsError> {
        let mut reader = CopyReader::new(source, algorithms, cancel, on_bytes);
        match &mut self.inner {
            Inner::Zip(zip) => zip.add_file(name, source.len(), &mut reader, times, buf, cancel)?,
            Inner::SevenZ { writer, file } => {
                let start = file.stream_position()?;
                let entry = seven_entry(sevenz_rust2::ArchiveEntry::new_file(name), times);
                writer.set_content_methods(seven_methods(source.len(), STREAMED_DICT_MAX));
                let pushed = if source.is_empty() {
                    writer.push_archive_entry(entry, None::<&[u8]>).map(|_| ())
                } else {
                    // The writer reads 4 KiB at a time: not one source
                    // read each.
                    let buffered = std::io::BufReader::with_capacity(buf.len(), &mut reader);
                    writer.push_archive_entry(entry, Some(buffered)).map(|_| ())
                };
                if let Err(e) = pushed {
                    file.seek(SeekFrom::Start(start))?;
                    file.set_len(start)?;
                    return Err(if cancel.is_cancelled() {
                        ForensicsError::Cancelled
                    } else {
                        seven_error(e)
                    });
                }
            }
        }
        Ok(reader.done())
    }

    /// Appends an entry [`ArchiveKind::prepare`]d by the same kind.
    pub fn push(&mut self, prepared: Prepared) -> Result<(), ForensicsError> {
        match (&mut self.inner, prepared.0) {
            (Inner::Zip(zip), Body::Zip(entry, data)) => zip.push(entry, &data)?,
            (Inner::SevenZ { writer, file }, Body::SevenZ(block)) => {
                let start = file.stream_position()?;
                if let Err(e) = writer.push_prepared_block(block) {
                    file.seek(SeekFrom::Start(start))?;
                    file.set_len(start)?;
                    return Err(seven_error(e));
                }
            }
            (Inner::SevenZ { writer, .. }, Body::SevenZEmpty(entry)) => {
                writer
                    .push_archive_entry(entry, None::<&[u8]>)
                    .map_err(seven_error)?;
            }
            _ => {
                return Err(ForensicsError::Unsupported(
                    "entry prepared for another archive format".into(),
                ))
            }
        }
        Ok(())
    }

    /// Adds folder `name` with its times.
    pub fn add_dir(&mut self, name: &str, times: Times) -> Result<(), ForensicsError> {
        match &mut self.inner {
            Inner::Zip(zip) => zip.add_dir(name, times)?,
            Inner::SevenZ { writer, .. } => {
                let entry = seven_entry(sevenz_rust2::ArchiveEntry::new_directory(name), times);
                writer
                    .push_archive_entry(entry, None::<&[u8]>)
                    .map_err(seven_error)?;
            }
        }
        Ok(())
    }

    /// Writes the archive's directory: readable from here on.
    pub fn finish(self) -> Result<(), ForensicsError> {
        match self.inner {
            Inner::Zip(zip) => zip.finish()?,
            Inner::SevenZ { writer, .. } => {
                writer.finish()?;
            }
        }
        Ok(())
    }
}

fn seven_error(e: sevenz_rust2::Error) -> ForensicsError {
    ForensicsError::Io(std::io::Error::other(e.to_string()))
}

fn seven_entry(
    mut entry: sevenz_rust2::ArchiveEntry,
    [c, m, a]: Times,
) -> sevenz_rust2::ArchiveEntry {
    if let Some(t) = c.and_then(filetime) {
        entry.has_creation_date = true;
        entry.creation_date = t.into();
    }
    if let Some(t) = m.and_then(filetime) {
        entry.has_last_modified_date = true;
        entry.last_modified_date = t.into();
    }
    if let Some(t) = a.and_then(filetime) {
        entry.has_access_date = true;
        entry.access_date = t.into();
    }
    entry
}

/// 100 ns intervals since 1601 (Windows FILETIME), `None` before then.
fn filetime(t: SystemTime) -> Option<u64> {
    const EPOCH_DIFF: i128 = 116_444_736_000_000_000;
    let since_unix: i128 = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_nanos() / 100) as i128,
        Err(e) => -((e.duration().as_nanos() / 100) as i128),
    };
    u64::try_from(since_unix + EPOCH_DIFF).ok()
}

/// Seconds since 1970 if they fit the extended timestamp's 32 bits.
fn unix32(t: SystemTime) -> Option<i32> {
    let secs: i64 = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    i32::try_from(secs).ok()
}

/// MS-DOS time and date, in this machine's local time (1980 at least).
fn dos_time(t: Option<SystemTime>) -> (u16, u16) {
    let Some(t) = t else {
        return (0, 0x21); // 1980-01-01 00:00
    };
    let (secs, _) = dates::of_system(t);
    let local = secs + dates::Zone::system().offset(secs);
    let (year, month, day) = dates::civil(local.div_euclid(dates::DAY));
    if !(1980..=2107).contains(&year) {
        return (0, 0x21);
    }
    let secs = local.rem_euclid(dates::DAY);
    let time = ((secs / 3600) << 11) | ((secs / 60 % 60) << 5) | (secs % 60 / 2);
    let date = ((year - 1980) << 9) | (month << 5) | day;
    (time as u16, date as u16)
}

// --- ZIP ------------------------------------------------------------------------

/// Above this, an entry's local header carries ZIP64 sizes (deflate may
/// slightly expand incompressible data: well below the margin to 4 GiB).
const ZIP64_FROM: u64 = 0xF000_0000;
const U32_MAX: u64 = 0xFFFF_FFFF;

struct ZipEntry {
    name: String,
    crc: u32,
    compressed: u64,
    size: u64,
    offset: u64,
    method: u16,
    dos: (u16, u16),
    times: Times,
    dir: bool,
    zip64: bool,
}

struct ZipWriter {
    out: BufWriter<File>,
    entries: Vec<ZipEntry>,
}

/// The NTFS (0x000A) and extended timestamp (0x5455) extra fields; the
/// central directory's extended timestamp holds the modification only.
fn time_extras(times: Times, central: bool) -> Vec<u8> {
    let [c, m, a] = times;
    let mut out = Vec::new();
    // The NTFS field holds all three dates: only when all three are known
    // (never one put in the place of another); the extended timestamp below
    // says which it has.
    if let (Some(mf), Some(af), Some(cf)) = (
        m.and_then(filetime),
        a.and_then(filetime),
        c.and_then(filetime),
    ) {
        out.extend_from_slice(&0x000Au16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&24u16.to_le_bytes());
        for v in [mf, af, cf] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    let present: Vec<(u8, i32)> = [(1u8, m), (2, a), (4, c)]
        .into_iter()
        .filter_map(|(bit, t)| t.and_then(unix32).map(|v| (bit, v)))
        .collect();
    if !present.is_empty() {
        let flags = present.iter().fold(0u8, |f, (bit, _)| f | bit);
        let values: Vec<i32> = present
            .iter()
            .filter(|(bit, _)| !central || *bit == 1)
            .map(|(_, v)| *v)
            .collect();
        out.extend_from_slice(&0x5455u16.to_le_bytes());
        out.extend_from_slice(&((1 + 4 * values.len()) as u16).to_le_bytes());
        out.push(flags);
        for v in values {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out
}

impl ZipWriter {
    /// The local header, with the CRC and sizes known so far (a streamed
    /// entry's are patched after its data).
    fn local_header(&mut self, e: &ZipEntry) -> std::io::Result<()> {
        let name = e.name.as_bytes();
        if name.len() > usize::from(u16::MAX) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path too long for a ZIP entry",
            ));
        }
        let mut extra = Vec::new();
        if e.zip64 {
            extra.extend_from_slice(&1u16.to_le_bytes());
            extra.extend_from_slice(&16u16.to_le_bytes());
            extra.extend_from_slice(&e.size.to_le_bytes());
            extra.extend_from_slice(&e.compressed.to_le_bytes());
        }
        extra.extend(time_extras(e.times, false));
        let w = &mut self.out;
        w.write_all(&0x0403_4b50u32.to_le_bytes())?;
        w.write_all(&(if e.zip64 { 45u16 } else { 20 }).to_le_bytes())?;
        w.write_all(&0x0800u16.to_le_bytes())?; // UTF-8 names
        w.write_all(&e.method.to_le_bytes())?;
        w.write_all(&e.dos.0.to_le_bytes())?;
        w.write_all(&e.dos.1.to_le_bytes())?;
        w.write_all(&e.crc.to_le_bytes())?;
        if e.zip64 {
            w.write_all(&u32::MAX.to_le_bytes())?;
            w.write_all(&u32::MAX.to_le_bytes())?;
        } else {
            w.write_all(&(e.compressed as u32).to_le_bytes())?;
            w.write_all(&(e.size as u32).to_le_bytes())?;
        }
        w.write_all(&(name.len() as u16).to_le_bytes())?;
        w.write_all(&(extra.len() as u16).to_le_bytes())?;
        w.write_all(name)?;
        w.write_all(&extra)
    }

    fn add_file(
        &mut self,
        name: &str,
        expected: u64,
        reader: &mut CopyReader,
        times: Times,
        buf: &mut [u8],
        cancel: &CancellationToken,
    ) -> Result<(), ForensicsError> {
        let offset = self.out.stream_position()?;
        let mut e = ZipEntry {
            name: name.to_string(),
            crc: 0,
            compressed: 0,
            size: 0,
            offset,
            method: if expected == 0 { 0 } else { 8 },
            dos: dos_time(times[1]),
            times,
            dir: false,
            zip64: expected > ZIP64_FROM,
        };
        let written = (|| -> std::io::Result<()> {
            self.local_header(&e)?;
            let data_start = self.out.stream_position()?;
            let mut crc = crc32fast::Hasher::new();
            if e.method == 8 {
                let mut enc = flate2::write::DeflateEncoder::new(
                    &mut self.out,
                    flate2::Compression::default(),
                );
                loop {
                    let n = reader.read(buf)?;
                    if n == 0 {
                        break;
                    }
                    crc.update(&buf[..n]);
                    enc.write_all(&buf[..n])?;
                }
                enc.finish()?;
            }
            let end = self.out.stream_position()?;
            e.crc = crc.finalize();
            e.compressed = end - data_start;
            e.size = reader.offset;
            if !e.zip64 && (e.compressed >= U32_MAX || e.size >= U32_MAX) {
                return Err(std::io::Error::other("entry grew past 4 GiB"));
            }
            // Patch CRC and sizes.
            self.out.seek(SeekFrom::Start(offset + 14))?;
            self.out.write_all(&e.crc.to_le_bytes())?;
            if e.zip64 {
                let extra_at = offset + 30 + e.name.len() as u64 + 4;
                self.out.seek(SeekFrom::Start(extra_at))?;
                self.out.write_all(&e.size.to_le_bytes())?;
                self.out.write_all(&e.compressed.to_le_bytes())?;
            } else {
                self.out.write_all(&(e.compressed as u32).to_le_bytes())?;
                self.out.write_all(&(e.size as u32).to_le_bytes())?;
            }
            self.out.seek(SeekFrom::Start(end))?;
            Ok(())
        })();
        if let Err(err) = written {
            // Cut the entry off: the archive stays as it was before it.
            self.out.seek(SeekFrom::Start(offset))?;
            self.out.get_ref().set_len(offset)?;
            return Err(copy_error(err, cancel));
        }
        self.entries.push(e);
        Ok(())
    }

    /// Appends a prepared entry: its header and data in one go.
    fn push(&mut self, mut e: ZipEntry, data: &[u8]) -> std::io::Result<()> {
        e.offset = self.out.stream_position()?;
        let written = self.local_header(&e).and_then(|_| self.out.write_all(data));
        if let Err(err) = written {
            self.out.seek(SeekFrom::Start(e.offset))?;
            self.out.get_ref().set_len(e.offset)?;
            return Err(err);
        }
        self.entries.push(e);
        Ok(())
    }

    fn add_dir(&mut self, name: &str, times: Times) -> std::io::Result<()> {
        let e = ZipEntry {
            name: format!("{}/", name.trim_end_matches('/')),
            crc: 0,
            compressed: 0,
            size: 0,
            offset: self.out.stream_position()?,
            method: 0,
            dos: dos_time(times[1]),
            times,
            dir: true,
            zip64: false,
        };
        self.local_header(&e)?;
        self.entries.push(e);
        Ok(())
    }

    fn finish(mut self) -> std::io::Result<()> {
        let cd_start = self.out.stream_position()?;
        for e in &self.entries {
            let big = e.zip64 || e.size >= U32_MAX || e.compressed >= U32_MAX;
            let mut z64 = Vec::new();
            if big {
                z64.extend_from_slice(&e.size.to_le_bytes());
                z64.extend_from_slice(&e.compressed.to_le_bytes());
            }
            if e.offset >= U32_MAX {
                z64.extend_from_slice(&e.offset.to_le_bytes());
            }
            let mut extra = Vec::new();
            if !z64.is_empty() {
                extra.extend_from_slice(&1u16.to_le_bytes());
                extra.extend_from_slice(&(z64.len() as u16).to_le_bytes());
                extra.extend(z64);
            }
            extra.extend(time_extras(e.times, true));
            let needed: u16 = if extra.starts_with(&[1, 0]) { 45 } else { 20 };
            let w = &mut self.out;
            w.write_all(&0x0201_4b50u32.to_le_bytes())?;
            w.write_all(&45u16.to_le_bytes())?; // made by: MS-DOS, 4.5
            w.write_all(&needed.to_le_bytes())?;
            w.write_all(&0x0800u16.to_le_bytes())?;
            w.write_all(&e.method.to_le_bytes())?;
            w.write_all(&e.dos.0.to_le_bytes())?;
            w.write_all(&e.dos.1.to_le_bytes())?;
            w.write_all(&e.crc.to_le_bytes())?;
            let sizes = if big {
                [u32::MAX, u32::MAX]
            } else {
                [e.compressed as u32, e.size as u32]
            };
            w.write_all(&sizes[0].to_le_bytes())?;
            w.write_all(&sizes[1].to_le_bytes())?;
            w.write_all(&(e.name.len() as u16).to_le_bytes())?;
            w.write_all(&(extra.len() as u16).to_le_bytes())?;
            w.write_all(&0u16.to_le_bytes())?; // comment
            w.write_all(&0u16.to_le_bytes())?; // disk
            w.write_all(&0u16.to_le_bytes())?; // internal attributes
            w.write_all(&(if e.dir { 0x10u32 } else { 0 }).to_le_bytes())?;
            w.write_all(&(e.offset.min(U32_MAX) as u32).to_le_bytes())?;
            w.write_all(e.name.as_bytes())?;
            w.write_all(&extra)?;
        }
        let cd_end = self.out.stream_position()?;
        let count = self.entries.len() as u64;
        let cd_size = cd_end - cd_start;
        let w = &mut self.out;
        if count >= 0xFFFF || cd_start >= U32_MAX || cd_size >= U32_MAX {
            w.write_all(&0x0606_4b50u32.to_le_bytes())?;
            w.write_all(&44u64.to_le_bytes())?;
            w.write_all(&45u16.to_le_bytes())?;
            w.write_all(&45u16.to_le_bytes())?;
            w.write_all(&0u32.to_le_bytes())?;
            w.write_all(&0u32.to_le_bytes())?;
            w.write_all(&count.to_le_bytes())?;
            w.write_all(&count.to_le_bytes())?;
            w.write_all(&cd_size.to_le_bytes())?;
            w.write_all(&cd_start.to_le_bytes())?;
            w.write_all(&0x0706_4b50u32.to_le_bytes())?;
            w.write_all(&0u32.to_le_bytes())?;
            w.write_all(&cd_end.to_le_bytes())?;
            w.write_all(&1u32.to_le_bytes())?;
        }
        w.write_all(&0x0605_4b50u32.to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        w.write_all(&(count.min(0xFFFF) as u16).to_le_bytes())?;
        w.write_all(&(count.min(0xFFFF) as u16).to_le_bytes())?;
        w.write_all(&(cd_size.min(U32_MAX) as u32).to_le_bytes())?;
        w.write_all(&(cd_start.min(U32_MAX) as u32).to_le_bytes())?;
        w.write_all(&0u16.to_le_bytes())?;
        w.flush()
    }
}

#[cfg(test)]
mod tests {
    /// Only the modification known: no NTFS field (it would give it as the
    /// creation and the access too), the extended timestamp with its bit only.
    #[test]
    fn unknown_dates_are_never_filled_with_another() {
        let m = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let only_m = time_extras([None, Some(m), None], false);
        assert_ne!(only_m.get(..2), Some(&0x000Au16.to_le_bytes()[..]));
        assert_eq!(only_m.get(..2), Some(&0x5455u16.to_le_bytes()[..]));
        assert_eq!(only_m[4], 1, "the modification's bit alone");
        let all = time_extras([Some(m), Some(m), Some(m)], false);
        assert_eq!(all.get(..2), Some(&0x000Au16.to_le_bytes()[..]));
    }

    use super::*;
    use crate::datasource::file_source::FileDataSource;
    use crate::filesystem::archive;

    /// Writes two files and a folder, cancels a third, and reads the
    /// archive back with this crate's own reader.
    fn round_trip(kind: ArchiveKind, ext: &str) {
        let dir =
            std::env::temp_dir().join(format!("forensics-export-{ext}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.join("in.bin"), &content).unwrap();
        std::fs::write(dir.join("empty.bin"), b"").unwrap();
        // Incompressible: a prepared ZIP entry is stored.
        let noise: Vec<u8> = (0..50_000u64)
            .map(|i| {
                (i.wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407)
                    >> 56) as u8
            })
            .collect();
        std::fs::write(dir.join("noise.bin"), &noise).unwrap();
        let source = FileDataSource::open(&dir.join("in.bin")).unwrap();
        let empty = FileDataSource::open(&dir.join("empty.bin")).unwrap();
        let path = dir.join(format!("out.{ext}"));
        let t = super::super::parse_time("2020-05-06 07:08:09", crate::filesystem::TimeBasis::Utc);
        let sha = crate::hash::algorithm("SHA-1").unwrap();
        let mut buf = vec![0u8; 65536];
        let mut sink = ArchiveSink::create(&path, kind).unwrap();
        sink.add_dir("docs", [t, t, t]).unwrap();
        let copied = sink
            .add_file(
                "docs/a.bin",
                &source,
                [t, t, t],
                &[sha.as_ref()],
                &mut buf,
                &CancellationToken::new(),
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(copied.bytes, content.len() as u64);
        for (name, file) in [("docs/b.bin", "in.bin"), ("docs/c.bin", "noise.bin")] {
            let src = FileDataSource::open(&dir.join(file)).unwrap();
            let (prepared, copied) = kind
                .prepare(
                    name,
                    &src,
                    [t, t, t],
                    &[sha.as_ref()],
                    &CancellationToken::new(),
                    &mut |_| {},
                )
                .unwrap();
            assert_eq!(copied.bytes, src.len());
            sink.push(prepared).unwrap();
        }
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            sink.add_file(
                "docs/lost.bin",
                &source,
                [None; 3],
                &[],
                &mut buf,
                &cancelled,
                &mut |_| {}
            ),
            Err(ForensicsError::Cancelled)
        ));
        sink.add_file(
            "empty.bin",
            &empty,
            [None, t, None],
            &[],
            &mut buf,
            &CancellationToken::new(),
            &mut |_| {},
        )
        .unwrap();
        sink.finish().unwrap();
        // An existing archive is never overwritten.
        assert!(ArchiveSink::create(&path, kind).is_err());

        let archive_source = std::sync::Arc::new(FileDataSource::open(&path).unwrap());
        let fs = archive::open_volume(archive_source)
            .unwrap()
            .expect("an archive");
        let names: Vec<String> = fs
            .read_dir("/docs")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["a.bin", "b.bin", "c.bin"]);
        for (name, want) in [("a.bin", &content), ("b.bin", &content), ("c.bin", &noise)] {
            let entry = fs.open_entry(&format!("/docs/{name}"), None).unwrap();
            assert_eq!(&entry.read_range(0..entry.len()).unwrap(), want, "{name}");
        }
        let root = fs.read_dir("/").unwrap();
        let e = root.iter().find(|e| e.name == "empty.bin").unwrap();
        assert_eq!(e.logical_size, 0);
        assert!(e
            .modified
            .as_deref()
            .unwrap_or("")
            .starts_with("2020-05-06"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_zip_reads_back() {
        round_trip(ArchiveKind::Zip, "zip");
    }

    #[test]
    fn a_7z_reads_back() {
        round_trip(ArchiveKind::SevenZ, "7z");
    }
}
