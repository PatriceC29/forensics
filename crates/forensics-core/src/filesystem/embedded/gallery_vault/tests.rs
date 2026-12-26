use super::*;
use crate::datasource::memory::BytesSource;
use des::cipher::BlockCipherEncrypt;

/// DES (ECB, PKCS#5) the way the application writes a tail.
fn des_seal(key: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let pad = 8 - data.len() % 8;
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat_n(pad as u8, pad));
    let cipher = des::Des::new(&Array::from(*key));
    let mut out = Vec::new();
    for block in padded.chunks_exact(8) {
        let mut b = Array::from(<[u8; 8]>::try_from(block).unwrap());
        cipher.encrypt_block(&mut b);
        out.extend(<[u8; 8]>::from(b));
    }
    out
}

fn scramble(key: &[u8], b: u8, i: u64) -> u8 {
    b ^ key[(i % key.len() as u64) as usize] ^ (i as u8)
}

/// A vault file for `plain`: a stub in place of its first `head_len` bytes, then the mark, the scrambled
/// head, the tail.
fn vault(plain: &[u8], head_len: usize, full: bool, meta: Option<&str>) -> Vec<u8> {
    let key = [0xf3u8, 0xcf, 0x07, 0x47];
    let tail_key: [u8; 8] = *b"tianxiaw";
    let mut file = Vec::new();
    // The stub: not the picture's bytes (a PNG signature is all it has to look like).
    file.extend(b"\x89PNG\r\n\x1a\n");
    file.extend(std::iter::repeat_n(0u8, head_len - 8));
    for (i, b) in plain.iter().enumerate().skip(head_len) {
        file.push(if full {
            scramble(&key, *b, i as u64)
        } else {
            *b
        });
    }
    file.extend(HEAD_MARK);
    for (i, b) in plain[..head_len].iter().enumerate() {
        file.push(scramble(&key, *b, i as u64));
    }
    file.extend((head_len as u64).to_be_bytes());
    file.extend((plain.len() as u64).to_be_bytes());
    file.push(u8::from(full));
    let sealed_key = des_seal(&tail_key, &key);
    file.extend(&sealed_key);
    file.extend((sealed_key.len() as u64).to_be_bytes());
    let sealed_meta = meta
        .map(|m| des_seal(&tail_key, m.as_bytes()))
        .unwrap_or_default();
    file.extend(&sealed_meta);
    file.extend((sealed_meta.len() as u64).to_be_bytes());
    file.extend([1, 1]);
    file.extend(TAIL_MARK);
    file
}

fn picture(len: usize) -> Vec<u8> {
    let mut v = vec![0xff, 0xd8, 0xff, 0xdb];
    v.extend((0..len - 4).map(|i| (i * 7 + 3) as u8));
    v
}

#[test]
fn the_application_secret_is_what_its_code_decrypts() {
    // The constant the code decrypts gives `tianxiawuzei`, whose first 8 bytes are the tails' key.
    assert_eq!(
        des_open(SECRET_KEY, &SECRET_SEALED).unwrap(),
        b"tianxiawuzei"
    );
    assert_eq!(&tail_key().unwrap(), b"tianxiaw");
    // A padding that is not one is refused, never read past.
    assert!(des_open(b"tianxiaw", &[0u8; 8]).is_none());
    assert!(des_open(b"tianxiaw", &[0u8; 7]).is_none());
    assert!(des_open(b"tianxiaw", &[]).is_none());
}

#[test]
fn a_vault_file_gives_back_the_original_at_any_offset_and_says_what_it_was() {
    let original = picture(5000);
    let meta = r#"{"name":"cat.jpeg","uuid":"5a000001","create_time_utc":1690000000000}"#;
    let bytes = vault(&original, 2803, false, Some(meta));
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
    let tail = read_tail(source.as_ref()).unwrap();
    assert_eq!(tail.name.as_deref(), Some("cat.jpeg"));
    assert_eq!(tail.uuid.as_deref(), Some("5a000001"));
    assert_eq!(tail.created_ms, Some(1_690_000_000_000));
    assert_eq!(tail.size, 5000);
    let plain = Plain::new(Arc::clone(&source), tail, "cat.jpeg");
    assert_eq!(plain.len(), 5000);
    assert_eq!(plain.read_range(0..5000).unwrap(), original);
    // Any slice, across the head's end too.
    for (a, b) in [
        (0, 10),
        (2790, 2820),
        (2803, 2810),
        (4990, 5000),
        (100, 4000),
    ] {
        assert_eq!(
            plain.read_range(a..b).unwrap(),
            original[a as usize..b as usize],
            "{a}..{b}"
        );
    }
    assert!(plain.read_range(5000..5010).unwrap().is_empty());
}

#[test]
fn a_fully_scrambled_file_is_unscrambled_by_its_position_in_the_plain_file() {
    let original: Vec<u8> = (0..9000).map(|i| (i % 251) as u8).collect();
    let source: Arc<dyn DataSource> =
        Arc::new(BytesSource::new(vault(&original, 2803, true, None)));
    let tail = read_tail(source.as_ref()).unwrap();
    assert!(tail.name.is_none());
    let plain = Plain::new(source, tail, "db");
    assert_eq!(plain.read_range(0..9000).unwrap(), original);
    assert_eq!(plain.read_range(4090..4100).unwrap(), original[4090..4100]);
}

#[test]
fn what_is_not_a_vault_file_is_left_alone_and_a_damaged_one_never_panics() {
    assert!(read_tail(&BytesSource::new(vec![0; 10])).is_none());
    assert!(read_tail(&BytesSource::new(vec![0x89; 5000])).is_none());
    let good = vault(&picture(3000), 2803, false, Some("{}"));
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(good.clone()));
    assert!(items(&src).is_some());
    // Cut, or one byte changed, wherever.
    for n in 0..good.len() {
        let mut bad = good.clone();
        bad[n] = bad[n].wrapping_add(0x55);
        for bytes in [bad, good[..n].to_vec()] {
            let s: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
            if let Some(tail) = read_tail(s.as_ref()) {
                let plain = Plain::new(Arc::clone(&s), tail, "x");
                let _ = plain.read_range(0..plain.len().min(4096));
            }
            let _ = items(&s);
        }
    }
    // A length that claims more than the file has, or a head longer than the file.
    let mut lie = good.clone();
    let at = lie.len() - 8 - 2 - 8;
    lie[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(read_tail(&BytesSource::new(lie)).is_none());
}

#[test]
fn the_container_lists_the_plain_file_under_its_own_name() {
    let original = picture(4000);
    let meta = r#"{"name":"a/b.jpeg","uuid":"u1","create_time_utc":1690000000000}"#;
    let src: Arc<dyn DataSource> =
        Arc::new(BytesSource::new(vault(&original, 2803, false, Some(meta))));
    let items = items(&src).unwrap();
    assert_eq!(items.len(), 1);
    // A name that tries to leave its folder does not.
    assert_eq!(items[0].path, "a_b.jpeg");
    assert_eq!(items[0].size, 4000);
    let Content::Lazy(open) = &items[0].content else {
        panic!("a lazy element");
    };
    assert_eq!(open().unwrap().read_range(0..4000).unwrap(), original);
}

/// Real files of a vault (`FORENSICS_GALLERYVAULT_FILES`, one path a line).
#[test]
#[ignore]
fn real_gallery_vault() {
    use crate::datasource::file_source::FileDataSource;
    let Ok(paths) = std::env::var("FORENSICS_GALLERYVAULT_FILES") else {
        return;
    };
    for rel in paths.lines() {
        let src: Arc<dyn DataSource> =
            Arc::new(FileDataSource::open(std::path::Path::new(rel)).unwrap());
        let tail = read_tail(src.as_ref()).unwrap();
        let plain = Plain::new(Arc::clone(&src), tail.clone(), "x");
        let head = plain.read_range(0..16).unwrap();
        println!(
            "{rel}: {:?} size {} head {:02x?}",
            tail.name,
            tail.size,
            &head[..8]
        );
        if let Ok(out) = std::env::var("FORENSICS_OUT") {
            let n = rel.rsplit('/').next().unwrap();
            std::fs::write(
                format!("{out}/{n}.plain"),
                plain.read_range(0..plain.len()).unwrap(),
            )
            .unwrap();
        }
    }
}

/// What other modules' tests need: `plain` under the disguise, its head 2 803 bytes (or all of it, if shorter).
pub(super) fn disguise_for_tests(plain: &[u8]) -> Vec<u8> {
    let head = plain.len().clamp(8, 2803);
    let mut padded = plain.to_vec();
    padded.resize(padded.len().max(head), 0);
    vault(
        &padded,
        head,
        true,
        Some(r#"{"name":"galleryvault.db","create_time_utc":0}"#),
    )
}
