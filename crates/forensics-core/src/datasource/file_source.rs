use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

use positioned_io::{RandomAccessFile, ReadAt};

use super::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

/// Opens `path` in strict OS-level read-only mode. This is the actual
/// enforcement mechanism, not just convention: `.write(false)` means the
/// handle never requests write access at all (no `GENERIC_WRITE` on
/// Windows, no `O_WRONLY`/`O_RDWR` on Unix), so a write attempted through
/// this handle fails at the OS level even if a bug in our own code tried it.
///
/// Known, documented limitation: a plain `read()` may update the file's
/// `atime` unless the filesystem is mounted `noatime`. That changes
/// filesystem *metadata*, never file *content* — the integrity guarantee
/// required by the spec (§4, §29-12) is about content, so this is an
/// accepted side effect, not a violation of it.
#[cfg(windows)]
fn open_readonly_handle(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    OpenOptions::new()
        .read(true)
        .write(false)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(path)
}

#[cfg(not(windows))]
fn open_readonly_handle(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(false).open(path)
}

pub fn open_readonly(path: &Path) -> io::Result<File> {
    open_readonly_handle(path)
}

/// Phase 1's only `DataSource` backend: a single local file. Uses
/// `positioned-io`'s `RandomAccessFile` for `pread`-style positioned reads
/// with no shared cursor, which is both thread-safe for concurrent random
/// access and avoids the slow/unsafe seek-then-read pattern under
/// concurrency on Windows.
pub struct FileDataSource {
    file: Backing,
    metadata: SourceMetadata,
}

/// Where the bytes are: a file of the host, or a file of a volume named by a virtual
/// path ([`super::vfs`]) -- what lets the readers of virtual disks go through a disk
/// found inside an image without copying it.
enum Backing {
    Host(RandomAccessFile),
    Volume(std::sync::Arc<dyn DataSource>),
}

impl FileDataSource {
    pub fn open(path: &Path) -> Result<Self, ForensicsError> {
        Self::open_with_kind(path, BackendKind::LocalFile)
    }

    /// Same as [`open`](Self::open), but for a backend that's byte-for-byte
    /// identical to a plain file (a RAW/DD image is exactly this — a raw
    /// sector-by-sector copy) yet needs to report a different
    /// `backend_kind` to the rest of the app. See `raw_image.rs`'s
    /// `RawImageProvider`, its only other caller.
    pub fn open_with_kind(path: &Path, backend_kind: BackendKind) -> Result<Self, ForensicsError> {
        // A file of a volume named by a virtual path: the same source over it.
        if let Some(inner) = super::vfs::open(path) {
            let inner = inner?;
            let metadata = SourceMetadata {
                display_name: path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                backend_kind,
                origin_path: Some(path.to_path_buf()),
                size: inner.len(),
                readonly_verified: inner.metadata().readonly_verified,
                ..inner.metadata().clone()
            };
            return Ok(Self {
                file: Backing::Volume(inner),
                metadata,
            });
        }
        let std_file = open_readonly(path)?;
        let fs_metadata = std_file.metadata()?;
        let size = fs_metadata.len();

        let display_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());

        let metadata = SourceMetadata {
            display_name,
            backend_kind,
            origin_path: Some(path.to_path_buf()),
            size,
            created: fs_metadata.created().ok(),
            modified: fs_metadata.modified().ok(),
            accessed: fs_metadata.accessed().ok(),
            readonly_verified: true,
            platform_attributes: BTreeMap::new(),
        };

        let file = RandomAccessFile::try_new(std_file)?;

        Ok(Self {
            file: Backing::Host(file),
            metadata,
        })
    }
}

impl DataSource for FileDataSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match &self.file {
            Backing::Host(f) => f.read_at(offset, buf),
            Backing::Volume(v) => v.read_at(offset, buf),
        }
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}
