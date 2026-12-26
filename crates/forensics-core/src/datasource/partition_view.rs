//! A byte-range view into an already-open source (cahier des charges §5.3 /
//! partition-as-a-tree-child): a partition inside a disk image has no OS
//! device handle of its own to open, unlike a physical device's volume — it
//! is only ever a known offset+size within a parent `DataSource` that is
//! already open and being read. This wraps that parent (shared via `Arc` so
//! opening a partition never re-reads or duplicates the image) and rebases
//! every read onto the partition's own start offset.

use std::io;
use std::sync::Arc;

use super::{BackendKind, DataSource, SourceMetadata};

pub struct PartitionViewSource {
    parent: Arc<dyn DataSource>,
    offset: u64,
    metadata: SourceMetadata,
}

impl PartitionViewSource {
    /// The source this view is a range of.
    pub fn parent(&self) -> &Arc<dyn DataSource> {
        &self.parent
    }

    pub fn new(parent: Arc<dyn DataSource>, offset: u64, size: u64, display_name: String) -> Self {
        let metadata = SourceMetadata {
            display_name,
            backend_kind: BackendKind::PartitionView,
            origin_path: None,
            size,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: parent.metadata().readonly_verified,
            platform_attributes: Default::default(),
        };
        Self {
            parent,
            offset,
            metadata,
        }
    }
}

impl DataSource for PartitionViewSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        // Clamp so a read can never cross past this partition's own end into
        // whatever the parent holds next — the caller only ever sees this
        // partition's own byte range, never neighboring data.
        let remaining = self.metadata.size.saturating_sub(offset);
        let capped_len = (buf.len() as u64).min(remaining) as usize;
        if capped_len == 0 {
            return Ok(0);
        }
        self.parent
            .read_at(self.offset + offset, &mut buf[..capped_len])
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    fn block_size_hint(&self) -> u32 {
        self.parent.block_size_hint()
    }

    fn missing_bytes(&self) -> u64 {
        let held = self.parent.len().saturating_sub(self.offset);
        self.metadata.size.saturating_sub(held)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::file_source::FileDataSource;

    fn open_test_file(bytes: &[u8]) -> (tempfile::TempDir, Arc<dyn DataSource>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("evidence.dd");
        std::fs::write(&path, bytes).unwrap();
        let source = FileDataSource::open(&path).unwrap();
        (dir, Arc::new(source))
    }

    #[test]
    fn reads_are_rebased_onto_the_partition_offset() {
        let (_dir, parent) = open_test_file(b"0123456789ABCDEF");
        let view = PartitionViewSource::new(parent, 4, 6, "P1".to_string());
        assert_eq!(view.len(), 6);
        let data = view.read_range(0..6).unwrap();
        assert_eq!(&data, b"456789");
    }

    #[test]
    fn a_read_is_capped_at_the_partitions_own_end() {
        let (_dir, parent) = open_test_file(b"0123456789ABCDEF");
        let view = PartitionViewSource::new(parent, 4, 6, "P1".to_string());
        let mut buf = [0u8; 100];
        let n = view.read_at(0, &mut buf).unwrap();
        assert_eq!(n, 6);
        assert_eq!(&buf[..6], b"456789");
    }

    #[test]
    fn reports_its_own_backend_kind_and_no_origin_path() {
        let (_dir, parent) = open_test_file(b"0123456789ABCDEF");
        let view = PartitionViewSource::new(parent, 0, 4, "P1".to_string());
        assert_eq!(view.metadata().backend_kind, BackendKind::PartitionView);
        assert_eq!(view.metadata().origin_path, None);
    }

    #[test]
    fn a_partition_past_the_end_of_its_image_says_how_much_is_missing() {
        let (_dir, parent) = open_test_file(&[7u8; 1000]);
        // Whole, then cut at 400 of its 600 bytes, then entirely past the end.
        assert_eq!(
            PartitionViewSource::new(parent.clone(), 100, 600, "a".into()).missing_bytes(),
            0
        );
        assert_eq!(
            PartitionViewSource::new(parent.clone(), 800, 600, "b".into()).missing_bytes(),
            400
        );
        assert_eq!(
            PartitionViewSource::new(parent, 2000, 600, "c".into()).missing_bytes(),
            600
        );
    }
}
