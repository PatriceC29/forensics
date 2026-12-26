//! An attachment sealed the way Signal Desktop seals it (IV, AES-256-CBC, HMAC
//! of both, zeros after the plain file) opens as a container of one element,
//! read at random; a wrong key, a damaged file or no key at all opens nothing.

use aes::cipher::BlockModeEncrypt;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::filesystem::embedded;

const KEY: [u8; 64] = {
    let mut k = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        k[i] = i as u8 * 3 + 1;
        i += 1;
    }
    k
};

fn plain(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 251) as u8).collect()
}

/// `IV | ciphertext | HMAC`, the plain bytes padded with zeros to a block (and
/// a few more, as Signal does).
fn seal(plain: &[u8], key: &[u8; 64]) -> Vec<u8> {
    let iv = [0x5a; BLOCK];
    let mut body = plain.to_vec();
    body.resize(plain.len().next_multiple_of(BLOCK) + 2 * BLOCK, 0);
    let len = body.len();
    cbc::Encryptor::<aes::Aes256>::new_from_slices(&key[..32], &iv)
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut body, len)
        .unwrap();
    let mut out = iv.to_vec();
    out.extend_from_slice(&body);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[32..]).unwrap();
    mac.update(&out);
    out.extend_from_slice(&mac.finalize().into_bytes());
    out
}

fn publish(name: &str, size: usize, title: Option<&str>) {
    let mut table = std::collections::HashMap::new();
    table.insert(
        name.to_string(),
        Entry {
            key: KEY.to_vec(),
            size: size as u64,
            title: title.map(String::from),
            block: None,
            app: None,
            encoding: None,
        },
    );
    attachment_keys::set(table);
}

// One test: the key table is the process's, shared by the tests that run together.
#[test]
fn a_sealed_attachment_opens_as_one_element_and_a_wrong_key_opens_nothing() {
    let _keys = crate::crypto::attachment_keys::test_lock();
    let data = plain(1000);
    let sealed = seal(&data, &KEY);
    let name = "a".repeat(64);
    publish(&name, data.len(), Some("photo.jpg"));

    let fs = embedded::open(Arc::new(BytesSource::new(sealed.clone())), Some(&name))
        .unwrap()
        .expect("a container");
    let entries = fs.read_dir("/").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        (entries[0].name.as_str(), entries[0].logical_size),
        ("photo.jpg", 1000)
    );
    let src = fs
        .open_entry("/photo.jpg", Some(&entries[0].address))
        .unwrap();
    assert_eq!(src.len(), 1000);
    // The whole, then pieces that start and end inside blocks and at the end.
    assert_eq!(src.read_range(0..1000).unwrap(), data);
    for (a, b) in [
        (0u64, 1u64),
        (15, 17),
        (16, 32),
        (333, 700),
        (999, 1000),
        (990, 5000),
    ] {
        let b = b.min(1000);
        assert_eq!(
            src.read_range(a..b).unwrap(),
            data[a as usize..b as usize],
            "{a}..{b}"
        );
    }
    assert!(src.read_range(1000..1100).unwrap().is_empty());

    let open = |bytes: Vec<u8>, name: &str| {
        embedded::open(Arc::new(BytesSource::new(bytes)), Some(name)).unwrap()
    };
    // Without a title the element keeps the file's own name.
    publish(&name, data.len(), None);
    let untitled = open(sealed.clone(), &name).unwrap();
    assert_eq!(untitled.read_dir("/").unwrap()[0].name, name);

    let mut flipped = sealed.clone();
    flipped[100] ^= 1;
    assert!(open(flipped, &name).is_none());
    assert!(open(sealed[..sealed.len() - 5].to_vec(), &name).is_none());
    assert!(open(sealed.clone(), &"c".repeat(64)).is_none());
    let mut other = KEY;
    other[40] ^= 1;
    assert!(open(seal(&data, &other), &name).is_none());
    // A file smaller than its own header never panics.
    assert!(open(vec![1; 10], &name).is_none());
    attachment_keys::clear();
    assert!(open(sealed, &name).is_none());

    // A file in the body of a Chromium cache entry (WhatsApp Desktop's media
    // cache): an entry of the table with no key; the body is the element.
    let entry = |name: &str, body: &[u8]| {
        let eof = |flags: u32, size: u32| {
            let mut r = 0xf4fa_6f45_970d_41d8u64.to_le_bytes().to_vec();
            r.extend(flags.to_le_bytes());
            r.extend([0; 4]);
            r.extend(size.to_le_bytes());
            r.extend([0; 4]);
            r
        };
        let key =
            format!("https://_media_cache_v2_.whatsapp.com/lru-media-array-buffer-cache_{name}");
        let mut f = 0xfcfb_6d1b_a772_5c30u64.to_le_bytes().to_vec();
        f.extend(5u32.to_le_bytes());
        f.extend((key.len() as u32).to_le_bytes());
        f.extend([0; 8]);
        f.extend(key.as_bytes());
        f.extend(body);
        f.extend(eof(0, 0));
        f.extend(b"HTTP/1.1 200");
        f.extend(eof(0, 12));
        f
    };
    let jpeg = [&[0xff, 0xd8, 0xff, 0xe0][..], &plain(300)].concat();
    let mut table = std::collections::HashMap::new();
    table.insert(
        "0123456789abcdef_0".to_string(),
        Entry {
            key: Vec::new(),
            size: jpeg.len() as u64,
            title: None,
            block: None,
            app: None,
            encoding: None,
        },
    );
    table.insert(
        "fedcba9876543210_0".to_string(),
        Entry {
            key: Vec::new(),
            size: 5,
            title: Some("plan.pdf".into()),
            block: None,
            app: None,
            encoding: None,
        },
    );
    attachment_keys::set(table);
    let cached = open(entry("abc", &jpeg), "0123456789abcdef_0").expect("a container");
    let listed = cached.read_dir("/").unwrap();
    assert_eq!(
        (listed[0].name.as_str(), listed[0].logical_size),
        ("0123456789abcdef.jpg", jpeg.len() as u64),
        "named by its content when the application gives no name"
    );
    let body = cached.open_entry("/x", Some(&listed[0].address)).unwrap();
    assert_eq!(body.read_range(0..body.len()).unwrap(), jpeg);
    let named = open(entry("def", b"%PDF-"), "fedcba9876543210_0").unwrap();
    assert_eq!(named.read_dir("/").unwrap()[0].name, "plan.pdf");
    // Entered by address no name is given: the source's own name is used.
    let by_address = embedded::open(
        Arc::new(BytesSource::named(
            entry("abc", &jpeg),
            "0123456789abcdef_0".into(),
        )),
        None,
    )
    .unwrap();
    assert_eq!(
        by_address
            .expect("a container")
            .read_dir("/")
            .unwrap()
            .len(),
        1
    );
    // Not in the table, or not an entry: nothing.
    assert!(open(entry("abc", &jpeg), "0000000000000000_0").is_none());
    assert!(open(vec![7; 200], "0123456789abcdef_0").is_none());
    assert_eq!(
        embedded::attachment_items(
            "0123456789abcdef_0",
            &attachment_keys::get("0123456789abcdef_0").unwrap()
        )[0]
        .path,
        "0123456789abcdef"
    );
    attachment_keys::clear();

    // A WhatsApp media its web view cached encrypted (`f_<n>`): the 80-byte
    // keys of its `mediaKey`, the ciphertext from the start, a 10-byte MAC.
    let keys = whatsapp::keys(&[9; 32], &crate::messenger::MessageKind::Audio).unwrap();
    for len in [1000usize, 1024] {
        let audio = plain(len);
        let mut enc = audio.clone();
        enc.resize(len + BLOCK, 0);
        let n = cbc::Encryptor::<aes::Aes256>::new_from_slices(&keys[..32], &keys[32..48])
            .unwrap()
            .encrypt_padded::<aes::cipher::block_padding::Pkcs7>(&mut enc, len)
            .unwrap()
            .len();
        enc.truncate(n);
        let mut mac = Hmac::<Sha256>::new_from_slice(&keys[48..]).unwrap();
        mac.update(&keys[32..48]);
        mac.update(&enc);
        enc.extend_from_slice(&mac.finalize().into_bytes()[..whatsapp::MAC_LEN]);
        let mut table = std::collections::HashMap::new();
        table.insert(
            "f_0000b4".to_string(),
            Entry {
                key: keys.to_vec(),
                size: len as u64,
                title: Some("ptt-ABC.ogg".into()),
                block: None,
                app: None,
                encoding: None,
            },
        );
        attachment_keys::set(table);
        let fs = open(enc.clone(), "f_0000b4").expect("a container");
        let listed = fs.read_dir("/").unwrap();
        assert_eq!(
            (listed[0].name.as_str(), listed[0].logical_size),
            ("ptt-ABC.ogg", len as u64)
        );
        let src = fs.open_entry("/x", Some(&listed[0].address)).unwrap();
        assert_eq!(src.read_range(0..len as u64).unwrap(), audio);
        for (a, b) in [(0u64, 1u64), (15, 17), (16, 32), (333, 700), (990, 1000)] {
            assert_eq!(src.read_range(a..b).unwrap(), audio[a as usize..b as usize]);
        }
        // Another cache's `f_0000b4`, or this one damaged: no container.
        let mut flipped = enc.clone();
        flipped[3] ^= 1;
        assert!(open(flipped, "f_0000b4").is_none());
        assert!(open(enc[..enc.len() - 1].to_vec(), "f_0000b4").is_none());
        assert!(open(vec![0; 2000], "f_0000b4").is_none());
    }
    attachment_keys::clear();

    // Bodies inside a block file of Chromium's cache (`data_3`): this cache's
    // (the digest of its bytes) are its elements, in the order of their
    // place -- plain (Discord) or decrypted (a WhatsApp media); another
    // cache's body at the same place is not, nor is a file that is not a
    // block file.
    use sha2::Digest;
    let mut data_3 = vec![0u8; 8192 + 3 * 4096];
    let picture = b"RIFF0000WEBPVP8 a small picture".to_vec();
    data_3[8192 + 4096..8192 + 4096 + picture.len()].copy_from_slice(&picture);
    let voice = plain(500);
    let sealed_voice = {
        let mut enc = voice.clone();
        enc.resize(voice.len() + BLOCK, 0);
        let n = cbc::Encryptor::<aes::Aes256>::new_from_slices(&keys[..32], &keys[32..48])
            .unwrap()
            .encrypt_padded::<aes::cipher::block_padding::Pkcs7>(&mut enc, voice.len())
            .unwrap()
            .len();
        enc.truncate(n);
        let mut mac = Hmac::<Sha256>::new_from_slice(&keys[48..]).unwrap();
        mac.update(&keys[32..48]);
        mac.update(&enc);
        enc.extend_from_slice(&mac.finalize().into_bytes()[..whatsapp::MAC_LEN]);
        enc
    };
    data_3[8192..8192 + sealed_voice.len()].copy_from_slice(&sealed_voice);
    let block = |start: usize, bytes: &[u8]| attachment_keys::Block {
        start: start as u64,
        len: bytes.len() as u64,
        digest: Sha256::digest(bytes).into(),
    };
    let entries = [
        (
            block(8192 + 4096, &picture),
            Vec::new(),
            picture.len(),
            "b.webp",
        ),
        (
            block(8192, &sealed_voice),
            keys.to_vec(),
            voice.len(),
            "ptt.ogg",
        ),
        // Another cache's `data_3`: other bytes at that place.
        (
            block(8192 + 2 * 4096, b"elsewhere"),
            Vec::new(),
            9,
            "other.png",
        ),
    ];
    let table: std::collections::HashMap<String, Entry> = entries
        .iter()
        .map(|(b, key, size, title)| {
            (
                attachment_keys::block_name("data_3", b),
                Entry {
                    key: key.clone(),
                    size: *size as u64,
                    title: Some(title.to_string()),
                    block: Some(b.clone()),
                    app: None,
                    encoding: None,
                },
            )
        })
        .collect();
    attachment_keys::set(table);
    let fs = open(data_3.clone(), "data_3").expect("a container");
    let listed = fs.read_dir("/").unwrap();
    let names: Vec<&str> = listed.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        ["ptt.ogg", "b.webp"],
        "by place, the other cache's left"
    );
    let read = |i: usize| {
        let src = fs.open_entry("/x", Some(&listed[i].address)).unwrap();
        src.read_range(0..src.len()).unwrap()
    };
    assert_eq!(read(0), voice);
    assert_eq!(read(1), picture);
    // The treatment lists them in the same order from the case alone.
    let own: Vec<(String, Entry)> = attachment_keys::in_block_file("data_3")
        .into_iter()
        .filter(|(_, e)| e.title.as_deref() != Some("other.png"))
        .collect();
    let rows: Vec<String> = embedded::block_items(&own)
        .iter()
        .map(|i| i.path.clone())
        .collect();
    assert_eq!(rows, ["ptt.ogg", "b.webp"]);
    // Not a block file's name, or none of its bodies: nothing.
    assert!(open(data_3.clone(), "data_9x").is_none());
    assert!(open(vec![0; 9000], "data_3").is_none());
    attachment_keys::clear();

    // A Snapchat memory: a 48-byte key (key, IV), the ciphertext from the file's start, no MAC, the picture
    // 8 bytes into the plain text when something else precedes it.
    let memory = |prefix: usize| {
        let mut picture = vec![0xff, 0xd8, 0xff, 0xe0];
        picture.extend(plain(996));
        let mut text = vec![1, 0, 0, 0, 14, 111, 8, 0][..prefix].to_vec();
        text.extend(&picture);
        text.resize(text.len().next_multiple_of(BLOCK), 0);
        let (key, iv) = ([0x21u8; 32], [0x42u8; 16]);
        let len = text.len();
        cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded::<NoPadding>(&mut text, len)
            .unwrap();
        ([key.to_vec(), iv.to_vec()].concat(), picture, text)
    };
    for prefix in [0usize, 8] {
        let (key, picture, sealed) = memory(prefix);
        let mut table = std::collections::HashMap::new();
        table.insert(
            "m".repeat(32),
            Entry {
                key,
                size: sealed.len() as u64,
                title: Some("memory.jpg".into()),
                block: None,
                app: None,
                encoding: None,
            },
        );
        attachment_keys::set(table);
        let fs = embedded::open(Arc::new(BytesSource::new(sealed)), Some(&"m".repeat(32)))
            .unwrap()
            .expect("a container");
        let entry = &fs.read_dir("/").unwrap()[0];
        assert_eq!(entry.name, "memory.jpg");
        let src = fs.open_entry("/memory.jpg", Some(&entry.address)).unwrap();
        // The plain file begins with the picture's magic number, whatever came before it.
        assert!(src.len() as usize >= picture.len());
        assert_eq!(
            src.read_range(0..4).unwrap(),
            [0xff, 0xd8, 0xff, 0xe0],
            "prefix {prefix}"
        );
        assert_eq!(src.read_range(0..picture.len() as u64).unwrap(), picture);
        assert_eq!(src.read_range(17..333).unwrap(), picture[17..333]);
    }
    // Not a picture once decrypted: a key that does not fit opens nothing.
    let (_, _, sealed) = memory(0);
    let mut table = std::collections::HashMap::new();
    table.insert(
        "n".repeat(32),
        Entry {
            key: vec![0x77; 48],
            size: sealed.len() as u64,
            title: None,
            block: None,
            app: None,
            encoding: None,
        },
    );
    attachment_keys::set(table);
    assert!(
        embedded::open(Arc::new(BytesSource::new(sealed)), Some(&"n".repeat(32)))
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_avatar_opens_with_the_key_of_its_conversation() {
    use base64::Engine;
    let data = plain(1000);
    let sealed: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal(&data, &KEY)));
    let key = base64::engine::general_purpose::STANDARD.encode(KEY);
    // With its plain size: exactly the file.
    let avatar = decrypted(&sealed, &key, Some(1000)).unwrap();
    assert_eq!(avatar.read_range(0..avatar.len()).unwrap(), data);
    // Without: the cipher's size, the zeros after the file included.
    let avatar = decrypted(&sealed, &key, None).unwrap();
    assert_eq!(avatar.read_range(0..1000).unwrap(), data);
    // Another key, something that is no key, a file that is not sealed.
    let other = base64::engine::general_purpose::STANDARD.encode([9u8; 64]);
    assert!(decrypted(&sealed, &other, Some(1000)).is_none());
    assert!(decrypted(&sealed, "not base64!", Some(1000)).is_none());
    // A size bigger than the cipher holds is no size.
    let avatar = decrypted(&sealed, &key, Some(1 << 30)).unwrap();
    assert_eq!(avatar.len(), sealed.len() - 48);
    let junk: Arc<dyn DataSource> = Arc::new(BytesSource::new(vec![1; 500]));
    assert!(decrypted(&junk, &key, Some(100)).is_none());
}

/// `IV | AES-256-CBC (PKCS#7)` with the master key alone, as Threema Android seals its files.
fn seal_threema(plain: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let iv = [0x33; BLOCK];
    let pad = BLOCK - plain.len() % BLOCK;
    let mut body = plain.to_vec();
    body.resize(plain.len() + pad, pad as u8);
    let len = body.len();
    cbc::Encryptor::<aes::Aes256>::new_from_slices(key, &iv)
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut body, len)
        .unwrap();
    let mut out = iv.to_vec();
    out.extend_from_slice(&body);
    out
}

#[test]
fn a_threema_file_opens_with_the_master_key_and_its_padding_tells_its_size() {
    use base64::Engine;
    let master = [0x42u8; 32];
    let key = base64::engine::general_purpose::STANDARD.encode(master);
    // Lengths that fill their last block (a whole block of padding) and that do not.
    for len in [1usize, 15, 16, 17, 1000, 1024] {
        let data = plain(len);
        let sealed: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal_threema(&data, &master)));
        let file = decrypted(&sealed, &key, None).unwrap();
        assert_eq!(file.len(), len as u64, "{len}");
        assert_eq!(file.read_range(0..len as u64 + 10).unwrap(), data, "{len}");
        if len > 20 {
            assert_eq!(file.read_range(5..20).unwrap(), data[5..20]);
        }
    }
    // Another key leaves no valid padding; a file that is not blocks, or too short, is not one.
    let data = plain(1000);
    let sealed: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal_threema(&data, &master)));
    let other = base64::engine::general_purpose::STANDARD.encode([0x43u8; 32]);
    assert!(decrypted(&sealed, &other, None).is_none());
    let cut: Arc<dyn DataSource> = Arc::new(BytesSource::new(
        seal_threema(&data, &master)[..100].to_vec(),
    ));
    assert!(decrypted(&cut, &key, None).is_none());
    let tiny: Arc<dyn DataSource> = Arc::new(BytesSource::new(vec![1; 16]));
    assert!(decrypted(&tiny, &key, None).is_none());
}

#[test]
fn a_wickr_file_opens_whole_with_its_33_byte_key_and_the_tag_tells_a_wrong_key() {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit};
    use base64::Engine;
    let key: Vec<u8> = std::iter::once(0u8).chain(1..=32).collect();
    let data = plain(5000);
    let iv = [0x21u8; 12];
    let mut body = Aes256Gcm::new_from_slice(&key[1..])
        .unwrap()
        .encrypt((&iv).into(), data.as_slice())
        .unwrap();
    let tag = body.split_off(body.len() - 16);
    let mut sealed = vec![0u8];
    sealed.extend(iv);
    sealed.extend(tag);
    sealed.extend(body);
    let sealed: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed));
    let key64 = base64::engine::general_purpose::STANDARD.encode(&key);
    let file = decrypted(&sealed, &key64, None).unwrap();
    assert_eq!(file.len(), 5000);
    assert_eq!(file.read_range(0..6000).unwrap(), data);
    assert_eq!(file.read_range(100..200).unwrap(), data[100..200]);
    // Another key fails GCM's tag; a file cut short is not one.
    let mut other = key.clone();
    other[9] ^= 1;
    assert!(decrypted(
        &sealed,
        &base64::engine::general_purpose::STANDARD.encode(&other),
        None
    )
    .is_none());
    let tiny: Arc<dyn DataSource> = Arc::new(BytesSource::new(vec![0; 20]));
    assert!(decrypted(&tiny, &key64, None).is_none());
}

#[test]
fn an_scloud_object_opens_with_its_34_byte_key_and_shows_its_data() {
    use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};
    use base64::Engine;
    let mut key = b"SC".to_vec();
    key.extend(1..=32u8);
    let data = plain(3000);
    let meta = br#"{"Scloud_Segment_Number":0}"#;
    let mut object = Vec::new();
    object.extend(0x5343_6C64u32.to_be_bytes());
    object.extend((meta.len() as u32).to_be_bytes());
    object.extend((data.len() as u32).to_be_bytes());
    object.extend([0u8; 20]);
    object.extend(meta);
    object.extend(&data);
    let pad = 16 - object.len() % 16;
    object.extend(std::iter::repeat_n(pad as u8, pad));
    let len = object.len();
    cbc::Encryptor::<aes::Aes128>::new_from_slices(&key[2..18], &key[18..34])
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut object, len)
        .unwrap();
    let sealed: Arc<dyn DataSource> = Arc::new(BytesSource::new(object));
    let key64 = base64::engine::general_purpose::STANDARD.encode(&key);
    let file = decrypted(&sealed, &key64, None).unwrap();
    assert_eq!(file.len(), 3000);
    assert_eq!(file.read_range(0..4000).unwrap(), data);
    let mut other = key.clone();
    other[5] ^= 1;
    assert!(decrypted(
        &sealed,
        &base64::engine::general_purpose::STANDARD.encode(&other),
        None
    )
    .is_none());
}

#[test]
fn a_listed_wickr_file_reads_with_its_encrypted_files_properties_first_and_after() {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit};
    let key: Vec<u8> = std::iter::once(0u8).chain(1..=32).collect();
    let data = plain(2000);
    let iv = [0x22u8; 12];
    let mut body = Aes256Gcm::new_from_slice(&key[1..])
        .unwrap()
        .encrypt((&iv).into(), data.as_slice())
        .unwrap();
    let tag = body.split_off(body.len() - 16);
    let mut sealed = vec![0u8];
    sealed.extend(iv);
    sealed.extend(tag);
    sealed.extend(body);
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::named(sealed, "guid".into()));
    let entry = Entry {
        key,
        size: 2000,
        title: Some("photo.jpg".into()),
        block: None,
        app: None,
        encoding: None,
    };
    // The listing's decryption kept for the first read, and a later read's own: one source.
    let first = Decrypted::kept(
        Arc::clone(&source),
        "photo.jpg",
        wickr_plain(source.as_ref(), &entry.key).unwrap(),
    );
    let again = Decrypted::new(Arc::clone(&source), &entry, "photo.jpg").unwrap();
    for f in [&first, &again] {
        assert_eq!(f.len(), 2000);
        assert_eq!(f.read_range(0..2000).unwrap(), data);
    }
    let shown = |f: &Decrypted| {
        let m = f.metadata();
        format!(
            "{} {:?} {:?} {} {:?} {:?} {:?}",
            m.display_name,
            m.backend_kind,
            m.origin_path,
            m.size,
            m.created,
            m.modified,
            m.accessed
        )
    };
    assert_eq!(shown(&first), shown(&again));
}

#[test]
fn a_wire_asset_opens_whole_with_its_35_byte_key_and_the_padding_tells_a_wrong_key() {
    use aes::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
    let aes_key = [0x4bu8; 32];
    let iv = [0x13u8; 16];
    let data = plain(1234);
    let mut body = data.clone();
    body.resize(data.len() + BLOCK, 0);
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(&aes_key, &iv)
        .unwrap()
        .encrypt_padded::<Pkcs7>(&mut body, data.len())
        .unwrap()
        .to_vec();
    let mut sealed = iv.to_vec();
    sealed.extend(ciphertext);
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed.clone()));
    let mut key = b"WIR".to_vec();
    key.extend(aes_key);
    assert_eq!(key.len(), WIRE_KEY_LEN);
    assert_eq!(wire_plain(source.as_ref(), &key).unwrap(), data);
    // Listed as the plain file, read whole and in parts.
    let entry = Entry {
        key: key.clone(),
        size: 1234,
        title: Some("photo.jpg".into()),
        block: None,
        app: None,
        encoding: None,
    };
    assert!(fits(&source, &entry).is_some());
    let file = Decrypted::new(Arc::clone(&source), &entry, "photo.jpg").unwrap();
    assert_eq!(file.len(), 1234);
    assert_eq!(file.read_range(0..2000).unwrap(), data);
    assert_eq!(file.read_range(100..200).unwrap(), data[100..200]);
    // A key that does not fit gives bad padding (all but one time in 256: this one is checked); a file
    // cut to a part of a block, or empty, or another marker is not one.
    let mut other = key.clone();
    other[5] ^= 1;
    assert!(wire_plain(source.as_ref(), &other).is_none());
    let mut marker = key.clone();
    marker[0] = b'X';
    assert!(wire_plain(source.as_ref(), &marker).is_none());
    let cut: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed[..sealed.len() - 3].to_vec()));
    assert!(wire_plain(cut.as_ref(), &key).is_none());
    let tiny: Arc<dyn DataSource> = Arc::new(BytesSource::new(vec![0; 16]));
    assert!(wire_plain(tiny.as_ref(), &key).is_none());
}

/// Two Private Photo Vault vaults of the case have a picture of the same name (Photo Vault's format is
/// Threema's: `IV | AES-256-CBC`, PKCS#7): each file opens with the key that gives a picture, never the
/// other vault's; a file of that name that no key turns into a picture is left alone.
#[test]
fn of_two_vault_keys_of_one_name_the_one_that_gives_a_picture_opens_the_file() {
    let _keys = crate::crypto::attachment_keys::test_lock();
    let vault = |key: [u8; 32]| Entry {
        key: key.to_vec(),
        size: 0,
        title: None,
        block: None,
        app: Some("Private Photo Vault"),
        encoding: None,
    };
    let (k1, k2) = ([0x11u8; 32], [0x22u8; 32]);
    let name = "6A27-ITEM.jpeg";
    attachment_keys::set_all([(name.to_string(), vault(k1)), (name.to_string(), vault(k2))]);
    let mut jpeg = vec![0xff, 0xd8, 0xff, 0xdb];
    jpeg.extend(plain(400));
    for (key, len) in [(k1, 404u64), (k2, 404u64)] {
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal_threema(&jpeg, &key)));
        let items = embedded::open(src, Some(name)).unwrap().unwrap();
        let entries = items.read_dir("/").unwrap();
        assert_eq!(entries.len(), 1);
        let opened = items
            .open_entry(&format!("/{}", entries[0].name), Some(&entries[0].address))
            .unwrap();
        assert_eq!(opened.len(), len);
        assert_eq!(opened.read_range(0..4).unwrap(), [0xff, 0xd8, 0xff, 0xdb]);
    }
    // Not a picture under either key: not opened as one (the bytes are no container either).
    let other: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal_threema(&plain(400), &k1)));
    assert!(super::items(&other, Some(name)).is_none());
    attachment_keys::clear();
}

/// A file too large to be authenticated when listed (past `VERIFY_UP_TO`) is
/// authenticated when opened: altered, it gives nothing.
#[test]
fn a_large_altered_attachment_is_refused_when_opened() {
    let _keys = crate::crypto::attachment_keys::test_lock();
    let size = (VERIFY_UP_TO + 100) as usize;
    let mut sealed = seal(&plain(size), &KEY);
    let name = "b".repeat(64);
    publish(&name, size, Some("film.mp4"));
    let open = |bytes: Vec<u8>| {
        let fs = embedded::open(Arc::new(BytesSource::new(bytes)), Some(&name))
            .unwrap()
            .expect("a container");
        let e = fs.read_dir("/").unwrap().remove(0);
        fs.open_entry("/film.mp4", Some(&e.address))
            .and_then(|s| Ok(s.read_range(0..16)?))
    };
    assert_eq!(open(sealed.clone()).unwrap(), plain(16));
    sealed[size / 2] ^= 1;
    assert!(open(sealed).is_err());
}
