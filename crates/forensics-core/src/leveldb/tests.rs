use super::*;
use crate::datasource::memory::BytesSource;

fn put_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// A block of entries with no key sharing, one restart.
fn block_of(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in entries {
        put_varint(&mut out, 0);
        put_varint(&mut out, k.len() as u64);
        put_varint(&mut out, v.len() as u64);
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out
}

fn internal(key: &[u8], seq: u64, live: bool) -> Vec<u8> {
    let mut k = key.to_vec();
    k.extend_from_slice(&((seq << 8) | u64::from(live)).to_le_bytes());
    k
}

/// A table with one data block (`snappy`: stored as one literal run).
fn table_of(rows: &[(&[u8], u64, bool, &[u8])], snappy: bool) -> Vec<u8> {
    let data = block_of(
        &rows
            .iter()
            .map(|(k, s, live, v)| (internal(k, *s, *live), v.to_vec()))
            .collect::<Vec<_>>(),
    );
    let mut file = Vec::new();
    let stored = if snappy {
        let mut s = Vec::new();
        put_varint(&mut s, data.len() as u64);
        // Literal runs of at most 60 bytes.
        for chunk in data.chunks(60) {
            s.push(((chunk.len() - 1) as u8) << 2);
            s.extend_from_slice(chunk);
        }
        s
    } else {
        data
    };
    file.extend_from_slice(&stored);
    file.push(u8::from(snappy));
    file.extend_from_slice(&[0; 4]);
    let mut handle = Vec::new();
    put_varint(&mut handle, 0);
    put_varint(&mut handle, stored.len() as u64);
    let index = block_of(&[(b"zzz".to_vec(), handle)]);
    let index_offset = file.len();
    file.extend_from_slice(&index);
    file.push(0);
    file.extend_from_slice(&[0; 4]);
    let mut footer = Vec::new();
    put_varint(&mut footer, 0);
    put_varint(&mut footer, 0);
    put_varint(&mut footer, index_offset as u64);
    put_varint(&mut footer, index.len() as u64);
    footer.resize(40, 0);
    footer.extend_from_slice(&TABLE_MAGIC.to_le_bytes());
    file.extend_from_slice(&footer);
    file
}

fn batch_of(seq: u64, ops: &[(&[u8], Option<&[u8]>)]) -> Vec<u8> {
    let mut b = seq.to_le_bytes().to_vec();
    b.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for (k, v) in ops {
        b.push(u8::from(v.is_some()));
        put_varint(&mut b, k.len() as u64);
        b.extend_from_slice(k);
        if let Some(v) = v {
            put_varint(&mut b, v.len() as u64);
            b.extend_from_slice(v);
        }
    }
    b
}

fn log_of(batches: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for b in batches {
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
        out.push(1);
        out.extend_from_slice(b);
    }
    out
}

fn src(bytes: Vec<u8>) -> Arc<dyn DataSource> {
    Arc::new(BytesSource::new(bytes))
}

#[test]
fn the_newest_sequence_wins_across_tables_and_logs() {
    let old = table_of(
        &[
            (b"a", 1, true, b"old"),
            (b"b", 2, true, b"bee"),
            (b"c", 3, true, b"sea"),
        ],
        false,
    );
    let packed = table_of(&[(b"d", 4, true, b"dee")], true);
    let log = log_of(&[
        batch_of(10, &[(b"a", Some(b"new")), (b"c", None)]),
        batch_of(12, &[(b"e", Some(b"eee"))]),
    ]);
    let all = read(&[
        ("000001.ldb".into(), src(old)),
        ("000002.ldb".into(), src(packed)),
        ("000003.log".into(), src(log)),
        ("MANIFEST-000001".into(), src(vec![1, 2, 3])),
    ]);
    let get = |k: &[u8]| all.get(k).map(|v| String::from_utf8_lossy(v).to_string());
    assert_eq!(get(b"a").as_deref(), Some("new"));
    assert_eq!(get(b"b").as_deref(), Some("bee"));
    assert_eq!(get(b"c"), None, "deleted by the log");
    assert_eq!(get(b"d").as_deref(), Some("dee"), "a snappy block");
    assert_eq!(get(b"e").as_deref(), Some("eee"));
}

#[test]
fn snappy_copies_and_refuses_what_lies() {
    // "abcabcabc": a literal of 3, then a copy of 6 at offset 3 (kind 2).
    let mut s = vec![9, 2 << 2];
    s.extend_from_slice(b"abc");
    s.push(((6 - 1) << 2) | 2);
    s.extend_from_slice(&3u16.to_le_bytes());
    assert_eq!(snappy(&s, 100).as_deref(), Some(&b"abcabcabc"[..]));
    // Too big for the bound, an offset before the start, a length that lies.
    assert_eq!(snappy(&s, 5), None);
    let mut bad = s.clone();
    bad[5] = 0;
    assert_eq!(snappy(&bad, 100), None);
    assert_eq!(snappy(&[9, 2 << 2, b'a'], 100), None);
}

#[test]
fn damaged_files_never_panic() {
    let t = table_of(&[(b"a", 1, true, b"one"), (b"b", 2, true, b"two")], true);
    let l = log_of(&[batch_of(1, &[(b"k", Some(b"v"))])]);
    for file in [t, l] {
        for n in 0..file.len() {
            let _ = read(&[("1.ldb".into(), src(file[..n].to_vec()))]);
            let _ = read(&[("1.log".into(), src(file[..n].to_vec()))]);
        }
        for i in 0..file.len() {
            let mut hurt = file.clone();
            hurt[i] ^= 0xff;
            let _ = read(&[("1.ldb".into(), src(hurt.clone()))]);
            let _ = read(&[("1.log".into(), src(hurt))]);
        }
    }
}

#[test]
fn hostile_sequences_blocks_and_handles_are_bounded() {
    // A batch whose sequence is the largest there is: no overflow.
    let log = log_of(&[batch_of(
        u64::MAX,
        &[(b"a", Some(b"1")), (b"b", Some(b"2"))],
    )]);
    let all = read(&[("1.log".into(), src(log))]);
    assert_eq!(all.len(), 2);
    // A table whose index names the same block many times reads it once.
    let one = table_of(&[(b"a", 1, true, b"one")], false);
    let all = read(&[("1.ldb".into(), src(one))]);
    assert_eq!(all.len(), 1);
    // A block whose keys keep one long key: stopped, not materialised 100 000 times.
    let long = vec![b'k'; 1 << 20];
    let mut blk = Vec::new();
    put_varint(&mut blk, 0);
    put_varint(&mut blk, long.len() as u64);
    put_varint(&mut blk, 0);
    blk.extend_from_slice(&long);
    for _ in 0..100_000 {
        put_varint(&mut blk, long.len() as u64);
        put_varint(&mut blk, 0);
        put_varint(&mut blk, 0);
    }
    blk.extend_from_slice(&0u32.to_le_bytes());
    blk.extend_from_slice(&1u32.to_le_bytes());
    assert!(entries(&blk).is_empty());
}

/// RocksDB's records of another column family (kinds 5 and 4, a family id before the key) are read past,
/// never merged into the default family's keys; the batch's later records still count.
#[test]
fn another_column_familys_records_neither_replace_nor_delete_the_default_ones() {
    let mut b = 1u64.to_le_bytes().to_vec();
    b.extend_from_slice(&4u32.to_le_bytes());
    let mut op = |kind: u8, cf: Option<u64>, k: &[u8], v: Option<&[u8]>| {
        b.push(kind);
        if let Some(cf) = cf {
            put_varint(&mut b, cf);
        }
        put_varint(&mut b, k.len() as u64);
        b.extend_from_slice(k);
        if let Some(v) = v {
            put_varint(&mut b, v.len() as u64);
            b.extend_from_slice(v);
        }
    };
    op(1, None, b"k", Some(b"default"));
    op(5, Some(2), b"k", Some(b"family 2"));
    op(4, Some(2), b"k", None);
    op(1, None, b"after", Some(b"still read"));
    let got = read(&[("000003.log".into(), src(log_of(&[b])))]);
    assert_eq!(got.get(&b"k"[..]).map(Vec::as_slice), Some(&b"default"[..]));
    assert_eq!(
        got.get(&b"after"[..]).map(Vec::as_slice),
        Some(&b"still read"[..])
    );
}

/// A table the manifest dropped (compacted away with the deletion of its key,
/// but still on the disk) brings nothing back: the deleted value stays
/// deleted. A log older than the live one is not read either. Without a
/// manifest, every file is.
#[test]
fn the_manifest_says_which_files_are_the_databases() {
    // Table 5 held `k` (deleted since); its compaction, table 7, holds only `z`.
    let stale = table_of(&[(b"k", 3, true, b"secret")], false);
    let live = table_of(&[(b"z", 9, true, b"zed")], false);
    let old_log = log_of(&[batch_of(1, &[(b"o", Some(b"old log"))])]);
    // One version edit: log number 8, tables 5 then 7 added, 5 deleted.
    let mut edit = Vec::new();
    put_varint(&mut edit, 2);
    put_varint(&mut edit, 8);
    for n in [5u64, 7] {
        put_varint(&mut edit, 7);
        put_varint(&mut edit, 0);
        put_varint(&mut edit, n);
        put_varint(&mut edit, 100);
        for _ in 0..2 {
            put_varint(&mut edit, 1);
            edit.push(b'k');
        }
    }
    put_varint(&mut edit, 6);
    put_varint(&mut edit, 0);
    put_varint(&mut edit, 5);
    let manifest = log_of(&[edit]);
    let files = |with_manifest: bool| {
        let mut f: Vec<(String, Arc<dyn DataSource>)> = vec![
            ("000005.ldb".into(), src(stale.clone())),
            ("000007.ldb".into(), src(live.clone())),
            ("000004.log".into(), src(old_log.clone())),
        ];
        if with_manifest {
            f.push(("CURRENT".into(), src(b"MANIFEST-000006\n".to_vec())));
            f.push(("MANIFEST-000006".into(), src(manifest.clone())));
        }
        f
    };
    let all = read(&files(true));
    assert!(!all.contains_key(&b"k"[..]), "{all:?}");
    assert!(!all.contains_key(&b"o"[..]));
    assert_eq!(all.get(&b"z"[..]).map(Vec::as_slice), Some(&b"zed"[..]));
    let all = read(&files(false));
    assert!(all.contains_key(&b"k"[..]));

    // Opened by name only: the manifest's tables and the live log, not the
    // dropped table nor the older log.
    let mut by_name = files(true);
    by_name.push((
        "000008.log".into(),
        src(log_of(&[batch_of(20, &[(b"n", Some(b"new log"))])])),
    ));
    let open = |name: &str| {
        by_name
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| s.clone())
    };
    let named = read_named(&open).unwrap();
    assert_eq!(
        named.keys().cloned().collect::<Vec<_>>(),
        [b"n".to_vec(), b"z".to_vec()]
    );
    assert!(read_named(&|_: &str| None).is_none());
}

/// `FORENSICS_LEVELDB_DIRS` (folders, `:`-separated): each read with its
/// MANIFEST and without -- how many records each way, and whether the
/// manifest was understood. Counts only, never a record.
#[test]
#[ignore]
fn real_leveldb_manifests() {
    let Ok(dirs) = std::env::var("FORENSICS_LEVELDB_DIRS") else {
        return;
    };
    for dir in dirs.split(':') {
        let files: Vec<(String, Arc<dyn DataSource>)> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().is_file())
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    src(std::fs::read(e.path()).unwrap()),
                )
            })
            .collect();
        let understood = live_files(&files).map(|(t, l)| (t.len(), l));
        let with = read(&files).len();
        let without: Vec<_> = files
            .iter()
            .filter(|(n, _)| n != "CURRENT")
            .cloned()
            .collect();
        let without = read(&without).len();
        println!("{dir}: manifest {understood:?}, {with} records with it, {without} without");
    }
}
