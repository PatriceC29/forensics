//! Opt-in, disk/time-hungry regression for spec §29 criterion 11: browsing
//! and hashing a multi-GB source must not consume memory proportional to
//! its size. Not part of the default `cargo test` run — invoke explicitly:
//!
//! ```sh
//! cargo test -p forensics-core --test large_file_memory -- --ignored
//! ```
#![cfg(unix)]

use forensics_core::datasource::file_source::FileDataSource;
use forensics_core::datasource::DataSource;
use forensics_core::hash::HashService;
use forensics_core::job::CancellationToken;

fn current_rss_kb() -> u64 {
    let pid = std::process::id().to_string();
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .expect("failed to run `ps`");
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

#[test]
#[ignore]
fn peak_memory_stays_bounded_for_a_multi_gb_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("huge_sparse.bin");
    // 4 GiB, sparse — disposable test scaffolding created by the test
    // itself, never an analyzed source, so it does not conflict with the
    // read-only-of-sources principle.
    let size: u64 = 4 * 1024 * 1024 * 1024;
    {
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(size).unwrap();
    }

    let baseline_rss = current_rss_kb();

    let source = FileDataSource::open(&path).unwrap();
    assert_eq!(source.len(), size);

    for i in 0..200u64 {
        let offset = (i * 999_331) % (size - 4096);
        let mut buf = [0u8; 4096];
        source.read_at(offset, &mut buf).unwrap();
    }

    let hash_service = HashService::default();
    let cancel = CancellationToken::new();
    hash_service
        .compute(&source, &["SHA-256"], 4 * 1024 * 1024, &|_, _| {}, &cancel)
        .unwrap();

    let peak_rss = current_rss_kb();
    let growth_kb = peak_rss.saturating_sub(baseline_rss);

    // The assertion behind "no proportional memory": growth must stay in
    // the tens-of-MB range, nowhere near the 4 GiB source size.
    assert!(
        growth_kb < 200_000,
        "memory grew by {growth_kb} KB while processing a {size}-byte source \
         — expected bounded, non-proportional growth"
    );
}
