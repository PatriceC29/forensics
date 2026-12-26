use super::*;

#[test]
fn parses_the_file_provider_reparse_point() {
    // tag, data length, reserved | WOF {version 1, provider 2} | file
    // provider {version 1, algorithm}
    let mut data = vec![0x17, 0, 0, 0x80, 16, 0, 0, 0];
    data.extend_from_slice(&[1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0]);
    for (code, algo) in [
        (0, Algorithm::Xpress4K),
        (1, Algorithm::Lzx),
        (2, Algorithm::Xpress8K),
        (3, Algorithm::Xpress16K),
    ] {
        let mut d = data.clone();
        d.extend_from_slice(&[code, 0, 0, 0]);
        assert_eq!(parse_reparse(&d), Some(algo));
    }
    // WIM provider (WIMBoot): content outside the volume.
    let mut wim = data.clone();
    wim[12] = 1;
    wim.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(parse_reparse(&wim), None);
    // Truncated or another tag: not WOF, never a panic.
    assert_eq!(parse_reparse(&data[..10]), None);
    assert_eq!(parse_reparse(&[0x0C, 0, 0, 0xA0]), None);
}

#[test]
fn a_chunk_stored_at_full_size_is_left_uncompressed() {
    let raw = vec![7u8; 4096];
    assert_eq!(
        decompress_chunk(Algorithm::Xpress4K, &raw, 4096).unwrap(),
        raw
    );
}

#[test]
fn garbage_chunks_fail_cleanly_whatever_the_codec() {
    for algo in [Algorithm::Xpress4K, Algorithm::Lzx] {
        assert!(decompress_chunk(algo, &[0xAB; 100], 4096).is_err());
    }
}
