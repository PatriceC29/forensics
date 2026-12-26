use super::*;
use crate::datasource::memory::BytesSource;
use aes::cipher::BlockModeEncrypt;

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// `AF_split` (the inverse of the merge, with fixed "random" stripes).
fn af_split(key: &[u8], stripes: usize, hash: Hash) -> Vec<u8> {
    let ds = hash.size();
    let diffuse = |buf: &mut [u8]| {
        let mut out = Vec::new();
        for (i, chunk) in buf.chunks(ds).enumerate() {
            let h = hash.digest(&[&(i as u32).to_be_bytes(), chunk]);
            out.extend_from_slice(&h[..chunk.len()]);
        }
        buf.copy_from_slice(&out);
    };
    let n = key.len();
    let mut out = Vec::new();
    let mut d = vec![0u8; n];
    for s in 0..stripes - 1 {
        let block: Vec<u8> = (0..n).map(|i| (s * 31 + i * 7 + 5) as u8).collect();
        for (x, y) in d.iter_mut().zip(&block) {
            *x ^= y;
        }
        diffuse(&mut d);
        out.extend_from_slice(&block);
    }
    out.extend(d.iter().zip(key).map(|(a, b)| a ^ b));
    out
}

fn encrypt_xts(key: &[u8], first: u64, data: &mut [u8]) {
    let x = Xts128::new(
        Aes256::new(<&[u8; 32]>::try_from(&key[..32]).unwrap().into()),
        Aes256::new(<&[u8; 32]>::try_from(&key[32..]).unwrap().into()),
    );
    for (i, c) in data.chunks_exact_mut(SECTOR).enumerate() {
        x.encrypt_sector(c, get_tweak_default(u128::from(first) + i as u128));
    }
}

const PASS: &str = "correct horse battery";

/// A small LUKS1 volume: aes-xts-plain64, sha256, one key slot, a payload that is a
/// recognisable pattern (what a filesystem reader would see).
fn volume() -> (Vec<u8>, Vec<u8>) {
    let hash = Hash::Sha256;
    let key_len = 64;
    let stripes = 8;
    let mk: Vec<u8> = (0..key_len).map(|i| (i * 13 + 1) as u8).collect();
    let mut h = vec![0u8; 592];
    h[..6].copy_from_slice(MAGIC);
    h[6..8].copy_from_slice(&1u16.to_be_bytes());
    h[8..8 + 3].copy_from_slice(b"aes");
    h[40..40 + 11].copy_from_slice(b"xts-plain64");
    h[72..72 + 6].copy_from_slice(b"sha256");
    let payload_sectors = 8u32;
    put32(&mut h, 104, payload_sectors);
    put32(&mut h, 108, key_len as u32);
    // The digest of the master key.
    let digest_salt = [7u8; 32];
    let mut digest = [0u8; 20];
    hash.pbkdf2(&mk, &digest_salt, 10, &mut digest);
    h[112..132].copy_from_slice(&digest);
    h[132..164].copy_from_slice(&digest_salt);
    put32(&mut h, 164, 10);
    h[168..168 + 4].copy_from_slice(b"uuid");
    // Slot 0.
    let s = 208;
    put32(&mut h, s, LUKS1_SLOT_ACTIVE);
    put32(&mut h, s + 4, 5);
    let slot_salt = [9u8; 32];
    h[s + 8..s + 40].copy_from_slice(&slot_salt);
    put32(&mut h, s + 40, 2); // key material at sector 2
    put32(&mut h, s + 44, stripes as u32);
    let mut slot_key = vec![0u8; key_len];
    hash.pbkdf2(PASS.as_bytes(), &slot_salt, 5, &mut slot_key);
    let mut material = af_split(&mk, stripes, hash);
    material.resize((key_len * stripes).div_ceil(SECTOR) * SECTOR, 0);
    encrypt_xts(&slot_key, 0, &mut material);

    let mut img = vec![0u8; payload_sectors as usize * SECTOR + 16 * SECTOR];
    img[..592].copy_from_slice(&h);
    img[2 * SECTOR..2 * SECTOR + material.len()].copy_from_slice(&material);
    let plain: Vec<u8> = (0..16 * SECTOR).map(|i| (i % 253) as u8).collect();
    let mut enc = plain.clone();
    encrypt_xts(&mk, 0, &mut enc);
    img[payload_sectors as usize * SECTOR..].copy_from_slice(&enc);
    (img, plain)
}

#[test]
fn af_split_and_merge_are_inverse() {
    for hash in [Hash::Sha1, Hash::Sha256, Hash::Sha512] {
        let key: Vec<u8> = (0..64).map(|i| (i * 3) as u8).collect();
        let split = af_split(&key, 12, hash);
        assert_eq!(af_merge(&split, 64, 12, hash).unwrap(), key);
    }
    assert!(af_merge(&[0; 10], 64, 12, Hash::Sha1).is_none());
}

#[test]
fn a_luks1_volume_opens_with_its_pass_phrase_and_reads_back_in_the_clear() {
    let (img, plain) = volume();
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(img));
    assert!(detect(src.as_ref()));
    let header = LuksHeader::parse(src.as_ref()).unwrap();
    assert_eq!(
        (header.version, header.active_slots, header.key_bits),
        (1, 1, 512)
    );
    assert_eq!(header.cipher, "aes-xts-plain64");
    // A wrong pass phrase is a plain "no", not an error.
    assert!(unlock(Arc::clone(&src), "wrong").unwrap().is_none());
    let opened = unlock(src, PASS).unwrap().unwrap();
    assert_eq!(opened.len(), plain.len() as u64);
    assert_eq!(opened.read_range(0..opened.len()).unwrap(), plain);
    // A read across sectors, from the middle.
    assert_eq!(opened.read_range(700..1900).unwrap(), plain[700..1900]);
    // The sector read twice (the cache) gives the same bytes.
    assert_eq!(opened.read_range(3..9).unwrap(), plain[3..9]);
    assert_eq!(opened.read_range(3..9).unwrap(), plain[3..9]);
}

#[test]
fn a_cbc_essiv_payload_decrypts() {
    // aes-cbc-essiv:sha256 with a 128-bit key.
    let key = [0x42u8; 16];
    let c = Cipher::new(Mode::CbcEssivSha256, &key).unwrap();
    let plain: Vec<u8> = (0..SECTOR * 2).map(|i| (i % 241) as u8).collect();
    let mut enc = plain.clone();
    for (i, sector) in enc.chunks_exact_mut(SECTOR).enumerate() {
        let salt: [u8; 32] = Sha256::digest(key).into();
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let mut b = aes::Block::from(iv);
        Aes256::new((&salt).into()).encrypt_block(&mut b);
        let aes = Aes128::new((&key).into());
        let n = sector.len();
        cbc::Encryptor::<Aes128>::inner_iv_init(aes, &b)
            .encrypt_padded::<NoPadding>(sector, n)
            .unwrap();
    }
    c.decrypt(0, SECTOR, &mut enc);
    assert_eq!(enc, plain);
}

#[test]
fn unsupported_and_damaged_headers_are_refused_never_panicked_on() {
    let (img, _) = volume();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..500 {
        let mut b = img.clone();
        for _ in 0..1 + round % 12 {
            let at = (next() % 1200) as usize;
            b[at] = next() as u8;
        }
        if round % 5 == 0 {
            b.truncate((next() % b.len() as u64) as usize);
        }
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(b));
        let _ = detect(src.as_ref());
        // A mutated cost can ask for millions of iterations: parsed, not run.
        let cheap = LuksHeader::parse(src.as_ref()).is_ok_and(|h| {
            h.slots
                .iter()
                .all(|s| matches!(s.kdf, Kdf::Pbkdf2 { iterations, .. } if iterations <= 1000))
                && h.digests.iter().all(|d| d.iterations <= 1000)
        });
        if cheap {
            if let Ok(Some(o)) = unlock(src, PASS) {
                let _ = o.read_range(0..o.len().min(8192));
            }
        }
    }
    // A cipher this reader does not know is said so.
    let mut b = img;
    b[40..51].copy_from_slice(b"cbc-tcw\0\0\0\0");
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(b));
    assert!(LuksHeader::parse(src.as_ref()).is_err());
}

/// `FORENSICS_LUKS_IMG` + `FORENSICS_LUKS_PASS`: the whole decrypted payload written to
/// `FORENSICS_LUKS_OUT`, to compare byte for byte with `cryptsetup open` + `dd`.
#[test]
#[ignore]
fn real_luks_payload_dump() {
    let (Ok(img), Ok(pass), Ok(out)) = (
        std::env::var("FORENSICS_LUKS_IMG"),
        std::env::var("FORENSICS_LUKS_PASS"),
        std::env::var("FORENSICS_LUKS_OUT"),
    ) else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&img)).unwrap(),
    );
    let h = LuksHeader::parse(src.as_ref()).unwrap();
    println!(
        "LUKS{} {} slots {} kdfs {:?} segment offset {} sector {} tweak {}",
        h.version,
        h.cipher,
        h.active_slots,
        h.kdfs,
        h.segment.offset,
        h.segment.sector,
        h.segment.iv_tweak
    );
    let opened = unlock(src, &pass).unwrap().expect("no slot opens");
    println!("payload {} bytes", opened.len());
    std::fs::write(out, opened.read_range(0..opened.len()).unwrap()).unwrap();
}

/// `FORENSICS_LUKS_IMG` + `_PASS` + `FORENSICS_LUKS_PLAIN` (the payload decrypted by the
/// kernel): small reads at odd offsets give the same bytes.
#[test]
#[ignore]
fn real_luks_random_reads() {
    let (Ok(img), Ok(pass), Ok(plain)) = (
        std::env::var("FORENSICS_LUKS_IMG"),
        std::env::var("FORENSICS_LUKS_PASS"),
        std::env::var("FORENSICS_LUKS_PLAIN"),
    ) else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&img)).unwrap(),
    );
    let opened = unlock(src, &pass).unwrap().expect("no slot opens");
    let want = std::fs::read(plain).unwrap();
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for i in 0..5000 {
        let off = next() % want.len() as u64;
        let len = 1 + next() % 9000;
        let end = (off + len).min(want.len() as u64);
        let got = opened.read_range(off..end).unwrap();
        assert_eq!(
            got,
            want[off as usize..end as usize],
            "read {i} at {off} len {len}"
        );
    }
}

/// Writes [`volume`] to `testdata/luks_small.img` (the application's tests
/// open it as a source; pass phrase `correct horse battery`).
#[test]
#[ignore]
fn write_the_small_volume_fixture() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/luks_small.img");
    std::fs::write(path, volume().0).unwrap();
}
