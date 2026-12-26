use super::*;
use crate::datasource::memory::BytesSource;

/// The application's seal: AES-256-CFB, 128-bit feedback, the IV the conversation's name.
fn seal(name: &str, plain: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = aes::Aes256::new(&Array::from(*key));
    let mut previous = iv_of(name);
    let mut out = Vec::new();
    for chunk in plain.chunks(16) {
        let mut stream = Array::from(previous);
        cipher.encrypt_block(&mut stream);
        let sealed: Vec<u8> = chunk
            .iter()
            .zip(stream.iter())
            .map(|(p, k)| p ^ k)
            .collect();
        if sealed.len() == 16 {
            previous.copy_from_slice(&sealed);
        }
        out.extend(sealed);
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const ME: &str = "ada";
const PEER: &str = "bob@sip.example.org";

fn key() -> [u8; 32] {
    store_key(b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff").unwrap()
}

fn store(previews: &HashMap<String, Preview>) -> Store {
    let key = key();
    let conv =
        r#"{"displayName":"Bob","contactName":"bob","lastInteractionTime":"1704900000000000"}"#;
    // The application binds the ciphertext as TEXT: bytes that are not UTF-8 in a TEXT cell.
    let ev = |j: &str| format!("CAST(x'{}' AS TEXT)", hex(&seal(PEER, j.as_bytes(), &key)));
    let sql = format!(
        "CREATE TABLE conversations(name VARCHAR NOT NULL PRIMARY KEY, since TIMESTAMP, nextMsgNumber INTEGER, state INTEGER, data BLOB);
         CREATE TABLE events (eventid VARCHAR NOT NULL, inserted TIMESTAMP, msgNumber INTEGER, state INTEGER, data BLOB, convName VARCHAR NOT NULL);
         INSERT INTO conversations VALUES ('{PEER}', 1, 5, 0, x'{c}');
         INSERT INTO events VALUES
          ('e1', 1704897223, 1, 0, {e1}, '{PEER}'),
          ('e2', 1704897446, 2, 0, {e2}, '{PEER}'),
          ('e3', 1704900218, 3, 0, {e3}, '{PEER}'),
          ('e4', 1704898533, 4, 0, {e4}, '{PEER}');",
        c = hex(&seal(PEER, conv.as_bytes(), &key)),
        e1 = ev(r#"{"msgId":"e1","messageText":"Good morning!","isReceived":"0","creationTime":"1704897223456696","deliveryTime":"1704897224425000","readTime":"1704897239005000","messageStatus":"200"}"#),
        e2 = ev(r#"{"msgId":"e2","messageText":"Hello back","isReceived":"1","creationTime":"1704897443858059","readTime":"0"}"#),
        e3 = ev(r#"{"msgId":"e3","isCall":true,"isIncomingCall":0,"callDuration":115,"messageText":"Outgoing call (01:55)","creationTime":"1704900096098626"}"#),
        e4 = ev(r#"{"msgId":"e4","attachment":"E4-1704898533","contentType":"image/jpeg","messageText":"","isReceived":"1","creationTime":"1704898529124993"}"#),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&sql).unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
    .raw_text();
    read(&db, &key, Some(ME), previews)
}

#[test]
fn the_store_key_is_the_hash_of_the_salted_item_and_a_bad_item_gives_none() {
    // SHA-256 of "axo_key_salt" + the 32 bytes + zeros, over 128 bytes (computed apart).
    assert_eq!(
        hex(&key()),
        "a79d689865e8513ffd3d241bd3581f4e01203c18ff9c28f3c66a7a9fce11e13d"
    );
    assert!(store_key(b"short").is_none());
    assert!(store_key(&[b'z'; 64]).is_none());
    assert_ne!(store_key(&[b'0'; 64]), store_key(&[b'1'; 64]));
}

#[test]
fn the_second_layer_round_trips_and_the_iv_is_the_conversations_name() {
    let key = key();
    let plain = br#"{"messageText":"a text longer than one block of sixteen bytes"}"#;
    for name in [
        "bob",
        "alice-martin-1@sip.example.org",
        "a-name-of-exactly-sixteen-or-more-chars-xx",
    ] {
        let sealed = seal(name, plain, &key);
        assert_eq!(unseal(name, &sealed, &key), plain.to_vec(), "{name}");
    }
    // Another name is another IV: the first block does not open.
    let sealed = seal("bob", plain, &key);
    assert_ne!(unseal("alice", &sealed, &key)[..16], plain[..16]);
    // The IV: the name, then what the template had after the NUL.
    assert_eq!(&iv_of("bob"), b"bob\x00456789abcdef");
    assert_eq!(
        &iv_of("alice-martin-1@sip.example.org"),
        b"alice-martin-1@s"
    );
}

#[test]
fn texts_calls_attachments_and_receipts_are_read() {
    let mut previews = HashMap::new();
    previews.insert(
        "e4-1704898533".to_string(),
        Preview {
            name: Some("cat.jpeg".into()),
            size: Some(64185),
            mime: Some("image/jpeg".into()),
            image: Some(vec![0xff, 0xd8, 0xff]),
        },
    );
    let s = store(&previews);
    assert_eq!(s.account.id.as_deref(), Some(ME));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Bob"));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(m("e1").text.as_deref(), Some("Good morning!"));
    assert!(m("e1").from_me);
    assert_eq!(m("e1").sent.as_deref(), Some("2024-01-10 14:33:43"));
    assert_eq!(
        m("e1").receipts.as_deref(),
        Some("Delivered 2024-01-10 14:33:44 UTC\nRead 2024-01-10 14:33:59 UTC")
    );
    assert!(!m("e2").from_me);
    assert_eq!(m("e2").sender.as_deref(), Some(PEER));
    assert_eq!(m("e3").kind, MessageKind::Call);
    assert!(m("e3").from_me);
    assert_eq!(m("e3").text.as_deref(), Some("call: outgoing, 115 s"));
    // The picture is a preview: the application's file only holds a small image of it.
    assert_eq!(m("e4").kind, MessageKind::Image);
    assert_eq!(m("e4").text, None);
    let a = m("e4").attachment.as_ref().unwrap();
    assert_eq!(a.title.as_deref(), Some("cat.jpeg"));
    assert_eq!(a.size, Some(64185));
    assert_eq!(a.thumbnail_data.as_deref(), Some(&[0xff, 0xd8, 0xff][..]));
    assert!(a.path.is_none());
    assert_eq!(
        s.account.facts[0].value,
        "1 of 1 with a preview in the application's folder (the files are in its cloud)"
    );
    assert!(store(&HashMap::new())
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("e4"))
        .unwrap()
        .attachment
        .as_ref()
        .unwrap()
        .thumbnail_data
        .is_none());
}

#[test]
fn a_sc_file_gives_the_files_name_size_and_a_small_picture() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>metadata</key><dict><key>FileName</key><string>cat.jpeg</string>
<key>FileSize</key><integer>64185</integer><key>MimeType</key><string>image/jpeg</string>
<key>preview</key><string>/9j/4A==</string></dict></dict></plist>"#;
    let p = preview(xml.as_bytes()).unwrap();
    assert_eq!(p.name.as_deref(), Some("cat.jpeg"));
    assert_eq!(p.size, Some(64185));
    assert_eq!(p.image.as_deref(), Some(&[0xff, 0xd8, 0xff, 0xe0][..]));
    assert!(preview(b"not a plist").is_none());
    assert!(preview(b"").is_none());
}

#[test]
fn damaged_values_never_panic() {
    let key = key();
    let sealed = seal("bob", br#"{"messageText":"hi"}"#, &key);
    for n in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[n] = bad[n].wrapping_add(0x55);
        let _ = serde_json::from_slice::<Json>(&unseal("bob", &bad, &key));
        let _ = unseal("bob", &sealed[..n], &key);
    }
    assert!(unseal("", &[], &key).is_empty());
}

/// Real Hickman iPhone: `FORENSICS_SILENT_DB` = `ChatMessages_cipher.db`, `FORENSICS_CELLEBRITE_KEYCHAIN` the
/// extraction's keychain.
#[test]
#[ignore]
fn real_silent_phone_read() {
    use crate::datasource::file_source::FileDataSource;
    let (Ok(path), Ok(chain)) = (
        std::env::var("FORENSICS_SILENT_DB"),
        std::env::var("FORENSICS_CELLEBRITE_KEYCHAIN"),
    ) else {
        return;
    };
    let bytes = std::fs::read(chain).unwrap();
    let item = crate::messenger::ios_keychain::secret(
        &bytes,
        KEYCHAIN_GROUP,
        KEYCHAIN_ACCOUNT,
        Some(PWD_KEY_HEX_LEN),
    )
    .unwrap();
    let key = store_key(&item).unwrap();
    let src: Arc<dyn DataSource> =
        Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap());
    let db = open(src, None, &key).unwrap();
    let dir = format!("{}/Chat", group_folder(&path).unwrap());
    let previews: HashMap<String, Preview> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e
                .file_name()
                .to_string_lossy()
                .strip_suffix(".sc")?
                .to_lowercase();
            Some((name, preview(&std::fs::read(e.path()).ok()?)?))
        })
        .collect();
    let s = read(&db, &key, Some("account"), &previews);
    println!("{:?}", s.account.facts);
    for c in &s.chats {
        println!("chat {} {:?} {:?}", c.key, c.name, c.last_message);
    }
    for m in &s.messages {
        println!(
            "{:?} me={} {:?} {:?} att={:?} {:?}",
            m.sent,
            m.from_me,
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (
                a.title.clone(),
                a.size,
                a.thumbnail_data.as_ref().map(|t| t.len())
            )),
            m.receipts
        );
    }
}

/// The Android's cached SCloud objects opened with the keys an iPhone's events give
/// (`FORENSICS_SILENT_DB`, `FORENSICS_CELLEBRITE_KEYCHAIN`, `FORENSICS_SCLOUD_DIR` = a folder of objects).
#[test]
#[ignore]
fn real_scloud_objects() {
    use crate::datasource::file_source::FileDataSource;
    let (Ok(path), Ok(chain), Ok(dir)) = (
        std::env::var("FORENSICS_SILENT_DB"),
        std::env::var("FORENSICS_CELLEBRITE_KEYCHAIN"),
        std::env::var("FORENSICS_SCLOUD_DIR"),
    ) else {
        return;
    };
    let bytes = std::fs::read(chain).unwrap();
    let item =
        crate::messenger::ios_keychain::secret(&bytes, KEYCHAIN_GROUP, KEYCHAIN_ACCOUNT, Some(64))
            .unwrap();
    let key = store_key(&item).unwrap();
    let src: Arc<dyn DataSource> =
        Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap());
    let db = open(src, None, &key).unwrap();
    let mut keys: HashMap<String, Vec<u8>> = HashMap::new();
    for r in super::super::store_rows(&db, "events", None) {
        let Some(conv) = text(&r, "convName") else {
            continue;
        };
        if let Some(j) = json(&conv, r.get("data"), &key) {
            keys.extend(scloud_objects(&j).into_iter().map(|(_, l, k)| (l, k)));
        }
    }
    println!("{} locators", keys.len());
    for e in std::fs::read_dir(&dir).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().to_string();
        let Some(k) = keys.get(&name) else {
            println!("{name}: no key");
            continue;
        };
        let object = std::fs::read(e.path()).unwrap();
        match scloud_open(&object, k) {
            Some((meta, data)) => println!(
                "{name}: meta {} {:?} data {} magic {:02x?}",
                meta.len(),
                String::from_utf8_lossy(&meta[..meta.len().min(200)]),
                data.len(),
                &data[..data.len().min(4)]
            ),
            None => println!("{name}: not opened {:?}", scloud_lengths(&object, k)),
        }
    }
}

/// An SCloud object as the application writes it: AES-128-CBC of the header, metadata, data, padding.
fn scloud_object(meta: &[u8], data: &[u8], key: &[u8]) -> Vec<u8> {
    use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};
    let mut plain = Vec::new();
    plain.extend(0x5343_6C64u32.to_be_bytes());
    plain.extend((meta.len() as u32).to_be_bytes());
    plain.extend((data.len() as u32).to_be_bytes());
    plain.extend([0u8; 20]);
    plain.extend(meta);
    plain.extend(data);
    let pad = 16 - plain.len() % 16;
    plain.extend(std::iter::repeat_n(pad as u8, pad));
    let len = plain.len();
    cbc::Encryptor::<aes::Aes128>::new_from_slices(&key[2..18], &key[18..34])
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut plain, len)
        .unwrap();
    plain
}

#[test]
fn an_scloud_object_opens_with_the_key_its_event_gives_and_only_with_it() {
    let event: Json = serde_json::from_str(
        r#"{"cloudLocator":"MAIN","cloudKey":"{\"version\":2,\"current\":3,\"keySuite\":0,\"symkey\":\"00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF\"}",
            "segmentList":[[0,"SEG0","{\"version\":2,\"keySuite\":0,\"symkey\":\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\"}"],
                           [1,"../x","{\"keySuite\":0,\"symkey\":\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\"}"]]}"#,
    )
    .unwrap();
    let objects = scloud_objects(&event);
    // The locator that climbs is dropped.
    assert_eq!(objects.len(), 2);
    assert_eq!(
        (objects[0].0.as_str(), objects[0].1.as_str()),
        ("o", "MAIN")
    );
    assert_eq!(
        (objects[1].0.as_str(), objects[1].1.as_str()),
        ("0", "SEG0")
    );
    let att = scloud_att_key(&event).unwrap();
    let back = parse_scloud_att_key(&att);
    assert_eq!(back, objects);
    let key = &objects[1].2;
    let data = b"\xff\xd8\xff a picture of some length".to_vec();
    let object = scloud_object(br#"{"Scloud_Segment_Number":0}"#, &data, key);
    assert_eq!(scloud_lengths(&object, key), Some((27, data.len() as u64)));
    let (meta, plain) = scloud_open(&object, key).unwrap();
    assert_eq!(plain, data);
    assert_eq!(meta, br#"{"Scloud_Segment_Number":0}"#);
    // The other object's key, a cut object, another kind of key.
    assert!(scloud_open(&object, &objects[0].2).is_none());
    assert!(scloud_open(&object[..32], key).is_none());
    assert!(scloud_lengths(&object, &key[1..]).is_none());
    for n in 0..object.len() {
        let _ = scloud_open(&object[..n], key);
    }
    // A key of another suite is not one.
    assert!(scloud_key(r#"{"keySuite":1,"symkey":"00"}"#).is_none());
    assert!(parse_scloud_att_key("scloud:o:a/b=00").is_empty());
}
