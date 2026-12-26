use super::*;

fn digest_of(name: &str, data: &[u8]) -> String {
    let algo = algorithm(name).unwrap();
    let mut h = algo.new_hasher();
    // Fed in uneven pieces: a digest must not depend on how its input is cut.
    for piece in data.chunks(7_000_003) {
        h.update(piece);
    }
    h.finalize_hex()
}

#[test]
fn every_algorithm_matches_its_published_test_vector() {
    for (name, data, want) in [
        ("CRC-32", &b"123456789"[..], "cbf43926"),
        ("MD5", b"abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("SHA-1", b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        ("SHA-256", b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            "SHA-512",
            b"abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            "BLAKE2",
            b"abc",
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
        ),
        ("BLAKE3", b"abc", "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
    ] {
        assert_eq!(digest_of(name, data), want, "{name}");
    }
}

/// Vectors of the `ed2k` crate (blue variant), around the chunk boundary.
#[test]
fn ed2k_matches_reference_vectors_around_the_chunk_boundary() {
    for (len, byte, want) in [
        (0, 0u8, "31d6cfe0d16ae931b73c59d7e0c089c0"),
        (412, 0, "a89605d61bb80c73ead447285c05f588"),
        (412, 0x55, "41dfbddfe5a4b05236a0d932dd445a74"),
        (9_728_000, 0, "d7def262a127cd79096a108e7a9fc138"),
        (9_728_000, 0x55, "4127a47867b6110f0f86f2d9845fb374"),
        (9_728_412, 0, "9828f449478a35b909e86ba9bdbce24b"),
        (9_728_412, 0x55, "ac4fd3e805f05d29e3e119f0f3e61bf0"),
        (19_456_000, 0, "194ee9e4fa79b2ee9f8829284c466051"),
    ] {
        assert_eq!(
            digest_of("ed2k", &vec![byte; len]),
            want,
            "{len} x {byte:#x}"
        );
    }
}

#[test]
fn hash_source_computes_every_requested_algorithm_in_one_pass() {
    struct Mem(Vec<u8>, crate::datasource::SourceMetadata);
    impl DataSource for Mem {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let start = (offset as usize).min(self.0.len());
            let n = buf.len().min(self.0.len() - start);
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
        fn metadata(&self) -> &crate::datasource::SourceMetadata {
            &self.1
        }
    }
    let meta = crate::datasource::SourceMetadata {
        display_name: String::new(),
        backend_kind: crate::datasource::BackendKind::FsFile,
        origin_path: None,
        size: 3,
        created: None,
        modified: None,
        accessed: None,
        readonly_verified: true,
        platform_attributes: Default::default(),
    };
    let source = Mem(b"abc".to_vec(), meta);
    let (sha1, md5) = (Sha1Algo, Md5Algo);
    let mut buf = [0u8; 2]; // smaller than the data: several reads
    let mut read = Vec::new();
    let out = hash_source(
        &source,
        &[&sha1, &md5],
        &mut buf,
        &CancellationToken::new(),
        &mut |n| read.push(n),
    )
    .unwrap();
    // Progress per read, not just at the end.
    assert_eq!(read, vec![2, 1]);
    assert_eq!(
        out,
        vec![
            (
                "SHA-1".to_string(),
                "a9993e364706816aba3e25717850c26c9cd0d89d".to_string()
            ),
            (
                "MD5".to_string(),
                "900150983cd24fb0d6963f7d28e17f72".to_string()
            ),
        ]
    );
}
