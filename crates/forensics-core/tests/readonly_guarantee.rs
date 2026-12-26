//! Automated regression for spec §29 criterion 12 ("guarantee that no
//! modification is made to the source file"). Reproduces the verification
//! method the spec itself suggests — hash before/after — as a standing,
//! CI-enforced test rather than a manual QA step.

use std::io::Write;

use forensics_core::datasource::file_source::FileDataSource;
use forensics_core::datasource::DataSource;
use forensics_core::hash::HashService;
use forensics_core::job::CancellationToken;
use forensics_core::search::{scan, RawQuery};
use sha2::{Digest, Sha256};

fn sha256_of_file(path: &std::path::Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    format!("{:x}", hasher.finalize())
}

#[test]
fn opening_reading_hashing_and_searching_never_modifies_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.bin");
    {
        let mut f = std::fs::File::create(&path).unwrap();
        let mut content = vec![0u8; 256 * 1024];
        for (i, b) in content.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let needle = b"FORENSICS-MARKER";
        content[123_456..123_456 + needle.len()].copy_from_slice(needle);
        f.write_all(&content).unwrap();
    }

    let before = sha256_of_file(&path);

    let source = FileDataSource::open(&path).unwrap();
    assert!(source.metadata().readonly_verified);

    for offset in [0u64, 1000, 123_450, source.len() - 10] {
        let mut buf = [0u8; 8];
        source.read_at(offset, &mut buf).unwrap();
    }

    let hash_service = HashService::default();
    let cancel = CancellationToken::new();
    let results = hash_service
        .compute(&source, &["MD5", "SHA-256"], 4096, &|_, _| {}, &cancel)
        .unwrap();
    assert_eq!(results.len(), 2);

    let matches = std::sync::Mutex::new(Vec::new());
    let query = RawQuery::text("FORENSICS-MARKER", true, &["utf-8".to_string()]).unwrap();
    scan(
        &source,
        0..source.len(),
        &query,
        2,
        &cancel,
        &|m| {
            matches.lock().unwrap().push(m);
            true
        },
        &|_| {},
    )
    .unwrap();
    let matches = matches.into_inner().unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].offset, 123_456);

    drop(source);

    let after = sha256_of_file(&path);
    assert_eq!(
        before, after,
        "source content changed after the read-only analysis flow"
    );
}
