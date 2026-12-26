//! A source that counts the bytes read through it: what a treatment whose
//! reader (a viewer, a decoder) gives no progress of its own reports a
//! file's advancement by.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use super::{DataSource, SourceMetadata};

/// `inner`, every byte read from it added to `read`. A byte read twice is
/// counted twice: the total can pass the source's length.
pub struct CountingSource {
    inner: Arc<dyn DataSource>,
    read: Arc<AtomicU64>,
    failed: std::sync::atomic::AtomicBool,
}

impl CountingSource {
    pub fn new(inner: Arc<dyn DataSource>, read: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            read,
            failed: Default::default(),
        }
    }

    /// Whether a read failed (a reader that keeps going over an error -- zeros for what it could not
    /// read -- does not say so itself).
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }
}

impl DataSource for CountingSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf).inspect_err(|_| {
            self.failed.store(true, Ordering::Relaxed);
        })?;
        self.read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        self.inner.metadata()
    }

    fn sequential(&self) -> bool {
        self.inner.sequential()
    }

    fn block_size_hint(&self) -> u32 {
        self.inner.block_size_hint()
    }

    fn extents(&self) -> Option<Vec<(u64, u64)>> {
        self.inner.extents()
    }

    fn missing_bytes(&self) -> u64 {
        self.inner.missing_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    #[test]
    fn the_bytes_read_are_counted() {
        let read = Arc::new(AtomicU64::new(0));
        let source = CountingSource::new(Arc::new(BytesSource::new(vec![7; 100])), read.clone());
        assert_eq!(source.len(), 100);
        assert_eq!(source.read_range(10..60).unwrap().len(), 50);
        let mut buf = [0u8; 8];
        assert_eq!(source.read_at(96, &mut buf).unwrap(), 4);
        assert_eq!(read.load(Ordering::Relaxed), 54);
        assert!(!source.failed());
    }

    /// A source whose every read fails.
    struct Unreadable(BytesSource);
    impl DataSource for Unreadable {
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn read_at(&self, _: u64, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("bad sector"))
        }
        fn metadata(&self) -> &SourceMetadata {
            self.0.metadata()
        }
    }

    #[test]
    fn a_failed_read_is_remembered() {
        let source = CountingSource::new(
            Arc::new(Unreadable(BytesSource::new(vec![0; 10]))),
            Arc::new(AtomicU64::new(0)),
        );
        assert!(source.read_range(0..4).is_err());
        assert!(source.failed());
    }
}
