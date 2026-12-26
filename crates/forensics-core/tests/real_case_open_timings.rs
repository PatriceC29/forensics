//! What opening a case costs, step by step (`#[ignore]`d probes, release
//! build advised): `FORENSICS_IMAGES` (`|`-separated E01s: what the case's
//! reopening of its images reads), `FORENSICS_CASE_DB` (a **copy** of a
//! case: it is migrated if older -- the queries the interface makes as a
//! case loads, the status bar's among them).
use std::sync::Arc;
use std::time::Instant;

use forensics_core::case::parts::in_hand;
use forensics_core::datasource::DataSource;

#[test]
#[ignore]
fn real_image_reopen_timings() {
    let Ok(list) = std::env::var("FORENSICS_IMAGES") else {
        return;
    };
    for path in list.split('|') {
        let t = Instant::now();
        let src: Arc<dyn DataSource> = Arc::new(
            forensics_core::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(path))
                .unwrap(),
        );
        let opened = t.elapsed();
        let t = Instant::now();
        let parts = forensics_core::partition::PartitionSchemeRegistry::with_defaults()
            .identify(src.as_ref())
            .unwrap()
            .map(|(_, p)| p)
            .unwrap_or_default();
        let identified = t.elapsed();
        let mut vss = Vec::new();
        for p in &parts {
            let t = Instant::now();
            let n = forensics_core::vss::read_catalog(src.as_ref(), p.start)
                .map(|c| c.len())
                .unwrap_or(0);
            vss.push((p.start, n, t.elapsed()));
        }
        println!(
            "{path}\n  open {opened:?}, partitions {} in {identified:?}, vss {vss:?}",
            parts.len()
        );
    }
}

#[test]
#[ignore]
fn real_case_open_timings() {
    use forensics_core::case::*;
    let Ok(path) = std::env::var("FORENSICS_CASE_DB") else {
        return;
    };
    let path = std::path::Path::new(&path);
    let t = Instant::now();
    let v = schema_versions(path).unwrap();
    println!("schema_versions {v:?} {:?}", t.elapsed());
    let t = Instant::now();
    let case = Case::open(path).unwrap();
    println!("Case::open {:?}", t.elapsed());
    let c = case.connection();
    macro_rules! time {
        ($name:expr, $e:expr) => {{
            let t = Instant::now();
            let r = $e;
            println!(
                "{:<34} {:>10.1?}  {}",
                $name,
                t.elapsed(),
                format!("{:?}", r.as_ref().map(|_| ())).len()
            );
        }};
    }
    time!("list_sources", sources::list_sources(c));
    time!("list_hosts", hosts::list_hosts(c));
    time!("list_tags", tags::list_tags(c));
    time!("all_source_tags", tags::all_source_tags(c));
    time!("sources_tree_state", ui_state::get_sources_tree_state(c));
    time!("count_files", file_refs::count_files(c));
    time!("evidence_totals", sources::evidence_totals(c));
    time!("fulltext::counts", fulltext::counts(c, None));
    time!("fulltext::stale", fulltext::stale(c));
    time!("windows kind_counts", windows_artifacts::kind_counts(c));
    time!("mail::tree", mail::tree(c));
    time!(
        "case_digest_algorithms",
        hash_matches::case_digest_algorithms(&in_hand(c))
    );
    time!("perceptual::counts", perceptual::counts(&in_hand(c)));
    time!(
        "treatable_sources",
        file_refs::treatable_sources(&in_hand(c))
    );
    // What froze on 2026-12-25: a folder of 1 000 files opened, then their
    // digests stored again, as a treatment does.
    let files: Vec<(i64, i64, String)> = c
        .prepare(
            "SELECT f.id, f.source_id, f.address FROM file_ref f
             WHERE f.id IN (SELECT file_id FROM file_hash LIMIT 1000)
               AND f.source_id = (SELECT source_id FROM file_ref
                                  WHERE id = (SELECT file_id FROM file_hash LIMIT 1))",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    if let Some((_, source, _)) = files.first() {
        let addresses: Vec<&str> = files.iter().map(|f| f.2.as_str()).collect();
        time!(
            "hashes_for_addresses",
            file_hashes::hashes_for_addresses(c, *source, &addresses, &["MD5", "SHA-1"])
        );
        time!(
            "types_for_addresses",
            file_types::types_for_addresses(c, *source, &addresses)
        );
        time!(
            "matches_for_addresses",
            hash_matches::matches_for_addresses(c, *source, &addresses)
        );
        time!(
            "store_hash",
            files
                .iter()
                .try_for_each(|f| file_hashes::store_hash(c, f.0, "MD5", "00"))
        );
    }
    case.close(false).unwrap();
}
