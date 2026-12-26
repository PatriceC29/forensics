use crate::error::{Error, Result};
use crate::io_util::read_exact_at;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

/// A seekable byte stream an archive can be read from.
pub trait ArchiveRead: Read + Seek + Send {}
impl<T: Read + Seek + Send> ArchiveRead for T {}

/// Opens a fresh [`ArchiveRead`] positioned anywhere: what an archive kept
/// outside memory and outside the file system is read through (forensics
/// patch: an archive inside a disk image, never loaded whole).
pub type ArchiveOpener = Arc<dyn Fn() -> std::io::Result<Box<dyn ArchiveRead>> + Send + Sync>;

#[derive(Clone)]
pub(crate) enum ArchiveSource {
    Memory(Arc<[u8]>),
    File(Arc<PathBuf>),
    /// Read on demand through a caller-supplied opener; `len` is the
    /// stream's whole length.
    Reader { open: ArchiveOpener, len: u64 },
}

impl std::fmt::Debug for ArchiveSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Memory(data) => f.debug_tuple("Memory").field(&data.len()).finish(),
            Self::File(path) => f.debug_tuple("File").field(path).finish(),
            Self::Reader { len, .. } => f.debug_struct("Reader").field("len", len).finish(),
        }
    }
}

impl ArchiveSource {
    /// A seekable reader over a file- or reader-backed source (`None` for
    /// one in memory).
    pub(crate) fn open_seekable(&self) -> Result<Option<Box<dyn ArchiveRead>>> {
        match self {
            Self::Memory(_) => Ok(None),
            Self::File(path) => Ok(Some(Box::new(File::open(path.as_ref())?))),
            Self::Reader { open, .. } => Ok(Some(open()?)),
        }
    }

    pub(crate) fn read_range(&self, range: Range<usize>) -> Result<Vec<u8>> {
        match self {
            Self::Memory(data) => data
                .get(range)
                .map(|data| data.to_vec())
                .ok_or(Error::TooShort),
            _ => {
                let mut reader = self.open_seekable()?.ok_or(Error::TooShort)?;
                read_exact_at(&mut *reader, range.start, range.len())
            }
        }
    }

    pub(crate) fn copy_range_to(&self, range: Range<usize>, writer: &mut dyn Write) -> Result<()> {
        match self {
            Self::Memory(data) => {
                let data = data.get(range).ok_or(Error::TooShort)?;
                writer.write_all(data)?;
            }
            _ => {
                let mut reader = self.open_seekable()?.ok_or(Error::TooShort)?;
                reader.seek(SeekFrom::Start(range.start as u64))?;
                let mut limited = reader.take(range.len() as u64);
                std::io::copy(&mut limited, writer)?;
            }
        }
        Ok(())
    }

    pub(crate) fn range_reader(&self, range: Range<usize>) -> Result<Box<dyn Read + '_>> {
        match self {
            Self::Memory(data) => {
                let data = data.get(range).ok_or(Error::TooShort)?;
                Ok(Box::new(Cursor::new(data)))
            }
            _ => {
                let mut reader = self.open_seekable()?.ok_or(Error::TooShort)?;
                reader.seek(SeekFrom::Start(range.start as u64))?;
                Ok(Box::new(reader.take(range.len() as u64)))
            }
        }
    }

    pub(crate) fn len(&self) -> Result<usize> {
        match self {
            Self::Memory(data) => Ok(data.len()),
            Self::File(path) => usize::try_from(std::fs::metadata(path.as_ref())?.len())
                .map_err(|_| Error::InvalidHeader("archive size overflows host address size")),
            Self::Reader { len, .. } => usize::try_from(*len)
                .map_err(|_| Error::InvalidHeader("archive size overflows host address size")),
        }
    }

    pub(crate) fn bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::Memory(data) => Ok(data.to_vec()),
            Self::File(path) => Ok(std::fs::read(path.as_ref())?),
            Self::Reader { .. } => {
                let mut reader = self.open_seekable()?.ok_or(Error::TooShort)?;
                reader.seek(SeekFrom::Start(0))?;
                let mut out = Vec::new();
                reader.read_to_end(&mut out)?;
                Ok(out)
            }
        }
    }
}
