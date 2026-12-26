use super::*;

#[test]
fn a_chromium_origin_folder_is_the_origin() {
    assert_eq!(
        chromium_origin("https_web.example_0"),
        "https://web.example"
    );
    assert_eq!(
        chromium_origin("http_localhost_8080"),
        "http://localhost:8080"
    );
    assert_eq!(
        chromium_origin("chrome-extension_abcdef_0"),
        "chrome-extension://abcdef"
    );
}

#[test]
fn firefox_keys_are_read_as_text() {
    // A string: one byte a unit (+1), ended by 0.
    assert_eq!(
        firefox_key_text(&[0x30, b'k' + 1, b'1' + 1, 0]).unwrap(),
        "k1"
    );
    // A unit past 0x7E takes two bytes: 'é' (0xE9) -> 0x80 | (0xE9 - 0x7F).
    assert_eq!(
        firefox_key_text(&[0x30, 0x80, 0xE9 - 0x7F, 0]).unwrap(),
        "é"
    );
    // A number: 3.0's bits with the sign bit set, trailing zeros left out.
    let bits = (3.0f64.to_bits() | (1 << 63)).to_be_bytes();
    let trimmed: Vec<u8> = {
        let mut v = bits.to_vec();
        while v.last() == Some(&0) {
            v.pop();
        }
        v
    };
    let mut key = vec![0x10];
    key.extend(&trimmed);
    assert_eq!(firefox_key_text(&key).unwrap(), "3");
    // A negative number: all its bits flipped.
    let mut key = vec![0x10];
    key.extend((!(-2.5f64).to_bits()).to_be_bytes());
    assert_eq!(firefox_key_text(&key).unwrap(), "-2.5");
    // An array of a string and a number: the first item's type in the array's byte.
    let mut key = vec![0x50 + 0x30, b'a' + 1, 0, 0x10];
    key.extend(&trimmed);
    key.push(0);
    assert_eq!(firefox_key_text(&key).unwrap(), "[a, 3]");
}

#[test]
fn damaged_firefox_keys_never_panic() {
    // Arrays nested in first place (their type bytes added up), every byte value,
    // every cut.
    let deep = [0xF0u8, 0x50, 0x50, 0x50, 0x30, 2, 0, 0, 0, 0, 0];
    let _ = firefox_key_text(&deep);
    for first in 0..=255u8 {
        for len in 0..12 {
            let mut key = vec![first];
            key.extend((0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(first)));
            let _ = firefox_key_text(&key);
        }
    }
}

#[test]
fn a_value_is_json_with_its_bytes_in_base64() {
    use crate::indexeddb::Value as V;
    let v = V::Object(vec![
        ("n".into(), V::Double(3.0)),
        ("x".into(), V::Double(0.5)),
        ("when".into(), V::Date(1_700_000_000_000.0)),
        ("png".into(), V::Bytes(b"\x89PNG".to_vec())),
        ("list".into(), V::Array(vec![V::Null, V::Bool(true)])),
    ]);
    assert_eq!(
        value_text(&v),
        r#"{"list":[null,true],"n":3,"png":"iVBORw==","when":"2023-11-14 22:13:20","x":0.5}"#
    );
    // A string stays as it is.
    assert_eq!(value_text(&V::String("plain".into())), "plain");
}

#[test]
fn firefox_file_ids_tell_the_value_from_its_blobs() {
    assert_eq!(file_ids(".12"), (Some(12), vec![]));
    assert_eq!(file_ids("3 -4"), (None, vec![3, 4]));
    assert_eq!(file_ids(""), (None, vec![]));
}

#[test]
fn the_cache_index_names_the_caches_and_the_origin() {
    // CacheStorageIndex { cache { name: "v1", cache_dir: "abc" }, origin: "https://a.example/" }
    let cache = [&[0x0a, 2][..], b"v1", &[0x12, 3], b"abc"].concat();
    let mut index = vec![0x0a, cache.len() as u8];
    index.extend(&cache);
    index.extend([0x12, 18]);
    index.extend(b"https://a.example/");
    let (origin, caches) = cache_index(&index);
    assert_eq!(origin.as_deref(), Some("https://a.example/"));
    assert_eq!(caches, vec![("v1".to_string(), "abc".to_string())]);
}

/// `FORENSICS_WINDOWS_E01` + `FORENSICS_FOLDERS` (`Service Worker/CacheStorage`
/// folders of a volume, `;`-separated): each entry opened as the embedded
/// reader opens it, the bodies counted by extension. A BitLocker volume whose
/// protection is suspended is opened too.
#[test]
#[ignore]
fn real_cache_storage_bodies() {
    use crate::crypto::{bitlocker::BitLockerProvider, DecryptionProvider, Secret};
    use crate::datasource::{
        ewf_image::EwfDataSource, partition_view::PartitionViewSource, DataSource,
    };
    use std::sync::Arc;
    let (Ok(path), Ok(folders)) = (
        std::env::var("FORENSICS_WINDOWS_E01"),
        std::env::var("FORENSICS_FOLDERS"),
    ) else {
        return;
    };
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let fs = registry.mount(view.clone()).ok().flatten().or_else(|| {
            let unlocked = BitLockerProvider.unlock(view, &Secret::clear_key()).ok()?;
            registry.mount(unlocked).ok().flatten()
        });
        let Some(fs) = fs else { continue };
        for dir in folders.split(';') {
            let mut files = Vec::new();
            let mut stack = vec![(dir.to_string(), 0)];
            while let Some((d, depth)) = stack.pop() {
                for e in fs.read_dir(&d).unwrap_or_default() {
                    let p = format!("{d}/{}", e.name);
                    if !e.is_dir {
                        files.push((p, e.name.clone()));
                    } else if depth < 3 && e.name != "." && e.name != ".." {
                        stack.push((p, depth + 1));
                    }
                }
            }
            let (mut entries, mut containers) = (0, 0);
            let mut by: std::collections::BTreeMap<String, (usize, u64)> = Default::default();
            for (f, name) in &files {
                let Some(head) = fs.open_file(f).ok().and_then(|s| {
                    s.read_range(0..crate::filesystem::embedded::SNIFF_LEN as u64)
                        .ok()
                }) else {
                    continue;
                };
                if !crate::filesystem::embedded::candidate(name, &head) {
                    continue;
                }
                entries += 1;
                let src: Arc<dyn DataSource> = Arc::from(fs.open_file(f).unwrap());
                let Ok(Some(inner)) = crate::filesystem::embedded::open(src, Some(name)) else {
                    continue;
                };
                containers += 1;
                for e in inner.read_dir("/").unwrap_or_default() {
                    let ext = e
                        .name
                        .rsplit_once('.')
                        .map_or("", |(_, x)| x)
                        .to_lowercase();
                    let t = by.entry(ext).or_default();
                    t.0 += 1;
                    t.1 += e.logical_size;
                    if containers <= 3 {
                        println!("  {f} -> {} ({} bytes)", e.name, e.logical_size);
                    }
                }
            }
            println!(
                "{dir}: {} files, {entries} candidates, {containers} responses, {by:?}",
                files.len()
            );
        }
    }
}

#[test]
fn the_files_that_carry_elements_are_told_by_their_path() {
    use crate::artifacts::browser_carries_elements as carries;
    let chrome = "/Users/u/AppData/Local/Google/Chrome/User Data/Default";
    for yes in [
        format!("{chrome}/Local Storage/leveldb/000123.ldb"),
        format!("{chrome}/Local Storage/leveldb/000124.log"),
        format!("{chrome}/Cache/Cache_Data/0123456789abcdef_0"),
        format!("{chrome}/Service Worker/CacheStorage/a1/b2/0123456789abcdef_0"),
        "/p/storage/default/https+++a.example/cache/morgue/12/{x}.final".into(),
        "/p/storage/default/https+++a.example/ls/data.sqlite".into(),
        "/AppData/Local/Mozilla/Firefox/Profiles/p/cache2/entries/0123456789ABCDEF0123456789ABCDEF01234567"
            .into(),
    ] {
        assert!(carries(&yes), "{yes}");
    }
    for no in [
        format!("{chrome}/Local Storage/leveldb/CURRENT"),
        format!("{chrome}/Local Storage/leveldb/MANIFEST-000001"),
        format!("{chrome}/Code Cache/js/0123456789abcdef_0"),
        format!("{chrome}/Cache/Cache_Data/data_1"),
        format!("{chrome}/Storage/ext/abc/def/Local Storage/leveldb/000123.ldb"),
    ] {
        assert!(!carries(&no), "{no}");
    }
}

#[test]
fn a_partitioned_firefox_origin_is_readable() {
    assert_eq!(
        firefox_origin_text("https://www.google.com^partitionKey=%28https%2Cmlb.com%29"),
        "https://www.google.com (partitionKey=(https,mlb.com))"
    );
    assert_eq!(
        firefox_folder_origin("https+++a.example^userContextId=2"),
        "https://a.example (userContextId=2)"
    );
    assert_eq!(
        firefox_origin_text("https://a.example"),
        "https://a.example"
    );
    // A cut escape is kept as it is.
    assert_eq!(
        firefox_origin_text("https://a.example^x=%2"),
        "https://a.example (x=%2)"
    );
}
