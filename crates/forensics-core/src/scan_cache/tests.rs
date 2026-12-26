use super::*;
use crate::filesystem::{ChildInfo, ChildKind, DirEntry, MetadataField, RecoveryStatus};

fn entry(name: &str) -> UnreachableEntry {
    UnreachableEntry {
        entry: DirEntry {
            time_basis: None,
            children: Some(ChildInfo {
                kind: ChildKind::Ads,
                count: Some(2),
            }),
            name: name.to_string(),
            is_dir: false,
            logical_size: 42,
            physical_size: 4096,
            created: Some("2024-01-02 03:04:05".to_string()),
            modified: None,
            accessed: None,
            attributes: vec!["ARCHIVE", "HIDDEN"],
            node_id: 7,
            clusters_used: 1,
            deleted: true,
            recovery_status: Some(RecoveryStatus::Intact),
            virtual_file: false,
            address: "ntfs:7-1".to_string(),
            filesystem_metadata: vec![
                MetadataField::new("Owner (SID)", "S-1-5-18"),
                MetadataField::timestamp("Deleted", "2024-02-03 04:05:06"),
            ],
            extended_attributes: Vec::new(),
        },
        parent_address: Some("ntfs:5-5".to_string()),
        path_hint: format!("/{name}"),
    }
}

fn store_in(dir: &tempfile::TempDir, fp: u8) -> DiskScanStore {
    DiskScanStore::new(&dir.path().join("cache/source-1"), [fp; 32])
}

#[test]
fn a_stored_scan_round_trips_with_every_field() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir, 1);
    store.store(&[entry("a.txt"), entry("b.txt")]);
    let back = store.load().expect("a cache was just written");
    assert_eq!(back.len(), 2);
    assert_eq!(back[0].entry.name, "a.txt");
    assert_eq!(back[0].entry.attributes, vec!["ARCHIVE", "HIDDEN"]);
    assert_eq!(back[0].entry.recovery_status, Some(RecoveryStatus::Intact));
    assert_eq!(back[0].entry.filesystem_metadata[0].value, "S-1-5-18");
    assert_eq!(back[1].parent_address.as_deref(), Some("ntfs:5-5"));
    assert_eq!(back[1].path_hint, "/b.txt");
    // Every field, as the format (postcard) is positional.
    assert_eq!(format!("{:?}", back[0]), format!("{:?}", entry("a.txt")));
}

#[test]
fn a_cache_from_a_different_volume_is_not_served() {
    let dir = tempfile::tempdir().unwrap();
    store_in(&dir, 1).store(&[entry("a.txt")]);
    assert!(store_in(&dir, 2).load().is_none());
}

#[test]
fn a_truncated_or_garbage_cache_reads_as_no_cache() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir, 1);
    store.store(&[entry("a.txt"), entry("b.txt")]);
    let path = dir.path().join("cache/source-1/scan.bin");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    assert!(store.load().is_none());
    std::fs::write(&path, b"not a cache at all").unwrap();
    assert!(store.load().is_none());
}

#[test]
fn clearing_removes_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir, 1);
    store.store(&[entry("a.txt")]);
    store.clear();
    assert!(store.load().is_none());
}

/// A live device written between two sessions keeps the same boot sector:
/// the volume's own used/free state must still change the fingerprint.
#[test]
fn the_fingerprint_changes_with_the_volume_state_even_if_the_head_bytes_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.img");
    std::fs::write(&path, vec![7u8; 8192]).unwrap();
    let src = crate::datasource::file_source::FileDataSource::open(&path).unwrap();
    let a = fingerprint(&src, "ntfs", "100/40/60");
    assert_eq!(a, fingerprint(&src, "ntfs", "100/40/60"));
    assert_ne!(a, fingerprint(&src, "ntfs", "100/41/59"));
}
