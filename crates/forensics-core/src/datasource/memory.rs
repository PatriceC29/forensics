//! A `DataSource` over bytes the application already holds (a cover
//! picture taken out of a tag, an OLE stream read whole): what lets a
//! viewer or a container reader hand part of a file on as a source.

use crate::datasource::{BackendKind, DataSource, SourceMetadata};

pub struct BytesSource(Vec<u8>, SourceMetadata);

impl BytesSource {
    pub fn new(bytes: Vec<u8>) -> Self {
        let meta = SourceMetadata {
            display_name: "embedded".into(),
            backend_kind: BackendKind::LocalFile,
            origin_path: None,
            size: bytes.len() as u64,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        };
        Self(bytes, meta)
    }
}

impl BytesSource {
    /// Bytes shown under `display_name`.
    pub fn named(bytes: Vec<u8>, display_name: String) -> Self {
        let mut s = Self::new(bytes);
        s.1.display_name = display_name;
        s
    }

    /// Bytes shown under `display_name`, with the date the thing they stand for
    /// was last written (a symlink's target: the link's own modification time,
    /// which says when it was made).
    pub fn dated(bytes: Vec<u8>, display_name: String, modified: Option<String>) -> Self {
        let mut s = Self::named(bytes, display_name);
        if let Some(m) = modified {
            s.1.platform_attributes.insert("modified".to_string(), m);
        }
        s
    }

    /// An empty stand-in for something with no bytes of its own -- a host
    /// folder (`filesystem::host`), reached through its mounted filesystem.
    pub fn placeholder(display_name: String, origin_path: std::path::PathBuf) -> Self {
        let mut s = Self::new(Vec::new());
        s.1.display_name = display_name;
        s.1.origin_path = Some(origin_path);
        s
    }
}

impl DataSource for BytesSource {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - start);
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }
    fn metadata(&self) -> &SourceMetadata {
        &self.1
    }
}
