use super::*;

fn spec() -> Vec<u8> {
    (0..48u8).collect()
}

#[test]
fn a_backups_json_and_an_extractions_plist_give_the_same_spec() {
    let b64 = base64::engine::general_purpose::STANDARD.encode(spec());
    let json = serde_json::json!({ "items": [
        { "table": "genp", "acct": SPEC_ACCOUNT, "agrp": "U68MSDN6DR.org.whispersystems.signal", "v_Data": "(binary 48 bytes)", "v_Data_b64": b64 },
        { "table": "genp", "acct": SPEC_ACCOUNT, "agrp": "SUQ8J2PCT7.com.loki-project.loki-messenger", "v_Data_b64": base64::engine::general_purpose::STANDARD.encode([9u8; 48]) },
    ]})
    .to_string();
    assert_eq!(
        key_spec(json.as_bytes(), "org.whispersystems.signal"),
        Some(spec())
    );
    assert_eq!(
        key_spec(json.as_bytes(), "com.loki-project.loki-messenger"),
        Some(vec![9u8; 48])
    );
    assert_eq!(key_spec(json.as_bytes(), "net.whatsapp"), None);

    let mut item = plist::Dictionary::new();
    item.insert(
        "acct".into(),
        plist::Value::Data(SPEC_ACCOUNT.as_bytes().to_vec()),
    );
    item.insert(
        "agrp".into(),
        plist::Value::Data(b"U68MSDN6DR.org.whispersystems.signal".to_vec()),
    );
    item.insert("v_Data".into(), plist::Value::Data(spec()));
    // A secret of another length is not a key spec.
    let mut short = item.clone();
    short.insert("v_Data".into(), plist::Value::Data(vec![1; 32]));
    let mut root = plist::Dictionary::new();
    root.insert(
        "genp".into(),
        plist::Value::Array(vec![short.into(), item.into()]),
    );
    let mut bytes = Vec::new();
    plist::Value::Dictionary(root)
        .to_writer_xml(&mut bytes)
        .unwrap();
    assert_eq!(key_spec(&bytes, "org.whispersystems.signal"), Some(spec()));
    assert_eq!(
        key_spec(b"not a keychain", "org.whispersystems.signal"),
        None
    );
    assert_eq!(
        key_spec(b"{\"items\": 3}", "org.whispersystems.signal"),
        None
    );
}

/// A decrypted keychain with one table only is one, and a secret that is text is the same bytes either way.
#[test]
fn a_decrypted_keychain_reads_the_same_once_written_as_json() {
    let when = plist::Date::from_xml_format("0001-01-01T00:00:00Z").unwrap();
    let item = plist::Dictionary::from_iter([
        ("acct", plist::Value::String("pin".into())),
        ("agrp", plist::Value::String("ABC.com.example.vault".into())),
        ("svce", plist::Value::String("installation".into())),
        ("cdat", plist::Value::Date(when)),
        // Two of this application's own names, taken by the item.
        ("table", plist::Value::String("keys".into())),
        ("v_Data_b64", plist::Value::Data(b"AAAA".to_vec())),
        ("v_Data", plist::Value::Data(b"2468".to_vec())),
    ]);
    let of = |table: &str| {
        let root = plist::Dictionary::from_iter([(
            table,
            plist::Value::Array(vec![plist::Value::Dictionary(item.clone())]),
        )]);
        let mut bytes = Vec::new();
        plist::Value::Dictionary(root)
            .to_writer_binary(&mut bytes)
            .unwrap();
        bytes
    };
    let json = extraction_json(&of("inet")).unwrap();
    let doc: Json = serde_json::from_slice(&json).unwrap();
    assert_eq!(doc["items"][0]["table"], "inet");
    assert_eq!(doc["items"][0]["cdat"], "00010101000000Z");
    let plist = of("genp");
    let json = extraction_json(&plist).unwrap();
    let pins = generic_items(&plist, "com.example.vault");
    assert_eq!(pins[0].secret, b"2468");
    assert_eq!(generic_items(&json, "com.example.vault"), pins);
    assert_eq!(
        secret(&json, "com.example.vault", "pin", Some(4)).as_deref(),
        Some(&b"2468"[..])
    );
}

#[test]
fn a_spec_typed_as_a_password_is_96_hex_digits() {
    let hex: String = spec().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(spec_from_password(&hex), Some(spec()));
    assert_eq!(spec_from_password(&format!("x'{hex}'")), Some(spec()));
    assert_eq!(spec_from_password(&hex[2..]), None);
    assert_eq!(spec_from_password("password"), None);
    assert_eq!(spec_from_password(&"z".repeat(96)), None);
}

/// Cellebrite's undecrypted keychain: the item's secret and attributes are AES-256-GCM (a 32-byte
/// initialization vector) archives of an `SFAuthenticatedCiphertext`, the attributes' key being
/// unwrapped by the class key.
mod cellebrite {
    use super::super::cellebrite::dictionary;
    use super::*;
    use aes_gcm::aead::consts::U32;
    use aes_gcm::aead::Aead;
    use aes_gcm::KeyInit;
    use plist::{Dictionary, Uid, Value};
    use serde_json::json;

    fn der(name: &str, tag: u8, value: &[u8]) -> Vec<u8> {
        let mut inner = vec![0x0c, name.len() as u8];
        inner.extend(name.as_bytes());
        inner.extend([tag, value.len() as u8]);
        inner.extend(value);
        let mut pair = vec![0x30, inner.len() as u8];
        pair.extend(inner);
        pair
    }

    fn set(pairs: Vec<Vec<u8>>) -> Vec<u8> {
        let body: Vec<u8> = pairs.concat();
        let mut out = vec![0x31, 0x82, (body.len() >> 8) as u8, body.len() as u8];
        out.extend(body);
        out
    }

    /// The archive of an `SFAuthenticatedCiphertext` of `plain` under `key`.
    fn seal(plain: &[u8], key: &[u8]) -> Vec<u8> {
        let iv = [7u8; 32];
        let sealed = aes_gcm::AesGcm::<aes::Aes256, U32>::new_from_slice(key)
            .unwrap()
            .encrypt((&iv).into(), plain)
            .unwrap();
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        let mut root = Dictionary::new();
        root.insert("SFInitializationVector".into(), Value::Uid(Uid::new(2)));
        root.insert("SFCiphertext".into(), Value::Uid(Uid::new(3)));
        root.insert("SFAuthenticationCode".into(), Value::Uid(Uid::new(4)));
        let mut top = Dictionary::new();
        top.insert("root".into(), Value::Uid(Uid::new(1)));
        let mut d = Dictionary::new();
        d.insert("$archiver".into(), Value::String("NSKeyedArchiver".into()));
        d.insert("$top".into(), Value::Dictionary(top));
        d.insert(
            "$objects".into(),
            Value::Array(vec![
                Value::String("$null".into()),
                Value::Dictionary(root),
                Value::Data(iv.to_vec()),
                Value::Data(ct.to_vec()),
                Value::Data(tag.to_vec()),
            ]),
        );
        let mut out = Vec::new();
        Value::Dictionary(d).to_writer_binary(&mut out).unwrap();
        out
    }

    fn entry(account: &str, group: &str, secret: &[u8], class_key: &[u8]) -> Value {
        let attributes = vec![
            der("acct", 0x0c, account.as_bytes()),
            der("agrp", 0x0c, group.as_bytes()),
        ];
        entry_with(attributes, secret, class_key)
    }

    /// An item of these attributes, which the tool states to be a generic password.
    fn entry_with(attributes: Vec<Vec<u8>>, secret: &[u8], class_key: &[u8]) -> Value {
        let item_key = [9u8; 32];
        let secret_key = [5u8; 32];
        let mut meta = Dictionary::new();
        meta.insert("wrappedKey".into(), Value::Data(seal(&item_key, class_key)));
        meta.insert(
            "ciphertext".into(),
            Value::Data(seal(&set(attributes), &item_key)),
        );
        let mut data = Dictionary::new();
        data.insert(
            "ciphertext".into(),
            Value::Data(seal(&set(vec![der("v_Data", 0x04, secret)]), &secret_key)),
        );
        data.insert("unwrappedKey".into(), Value::Data(secret_key.to_vec()));
        let mut e = Dictionary::new();
        e.insert("table".into(), Value::String("genp".into()));
        e.insert("classKeyIdx".into(), Value::Integer(11.into()));
        e.insert("metadata".into(), Value::Dictionary(meta));
        e.insert("data".into(), Value::Dictionary(data));
        Value::Dictionary(e)
    }

    #[test]
    fn an_undecrypted_extraction_keychain_gives_the_key_spec() {
        let class_key = [3u8; 32];
        let spec: Vec<u8> = (0..48).collect();
        let mut classes = Dictionary::new();
        classes.insert("11".into(), Value::Data(class_key.to_vec()));
        let mut root = Dictionary::new();
        root.insert(
            "classKeyIdxToUnwrappedMetadataClassKey".into(),
            Value::Dictionary(classes),
        );
        root.insert(
            "keychainEntries".into(),
            Value::Array(vec![
                entry(
                    "Other",
                    "ABC.org.whispersystems.signal",
                    &[1; 48],
                    &class_key,
                ),
                entry(
                    SPEC_ACCOUNT,
                    "ABC.com.loki-project.loki-messenger",
                    &[2; 48],
                    &class_key,
                ),
                entry(
                    SPEC_ACCOUNT,
                    "ABC.org.whispersystems.signal",
                    &spec,
                    &class_key,
                ),
            ]),
        );
        let mut bytes = Vec::new();
        Value::Dictionary(root)
            .to_writer_binary(&mut bytes)
            .unwrap();
        assert_eq!(
            key_spec(&bytes, "org.whispersystems.signal").as_deref(),
            Some(&spec[..])
        );
        assert_eq!(
            key_spec(&bytes, "com.loki-project.loki-messenger").as_deref(),
            Some(&[2u8; 48][..])
        );
        assert!(key_spec(&bytes, "com.example.none").is_none());
    }

    /// An extraction's keychain written out as the `ios.keychain` artefact reads it: the
    /// attributes and a text secret in the clear, a binary one counted and kept in base64, an
    /// entry nothing opens counted as closed.
    #[test]
    fn an_undecrypted_extraction_keychain_is_written_out_in_the_clear() {
        let class_key = [3u8; 32];
        let mut classes = Dictionary::new();
        classes.insert("11".into(), Value::Data(class_key.to_vec()));
        let mut locked = Dictionary::new();
        locked.insert("table".into(), Value::String("inet".into()));
        locked.insert("classKeyIdx".into(), Value::Integer(7.into()));
        let mut root = Dictionary::new();
        root.insert(
            "classKeyIdxToUnwrappedMetadataClassKey".into(),
            Value::Dictionary(classes),
        );
        root.insert(
            "keychainEntries".into(),
            Value::Array(vec![
                entry("bob@example.org", "com.apple.mail", b"hunter2", &class_key),
                entry("key", "com.example.app", &[0, 1, 2, 255], &class_key),
                entry_with(
                    vec![
                        der("kcls", 0x02, &[1]),
                        der("klbl", 0x04, &[0xff, 0x01]),
                        der("agrp", 0x0c, b"com.example.app"),
                    ],
                    &[7, 8],
                    &class_key,
                ),
                Value::Dictionary(locked),
            ]),
        );
        let mut bytes = Vec::new();
        Value::Dictionary(root)
            .to_writer_binary(&mut bytes)
            .unwrap();
        let doc: Json = serde_json::from_slice(&extraction_json(&bytes).unwrap()).unwrap();
        let items = doc["items"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(
            (
                &items[0]["table"],
                &items[0]["acct"],
                &items[0]["agrp"],
                &items[0]["v_Data"]
            ),
            (
                &json!("genp"),
                &json!("bob@example.org"),
                &json!("com.apple.mail"),
                &json!("hunter2")
            )
        );
        assert_eq!(items[1]["v_Data"], json!("(binary 4 bytes)"));
        assert_eq!(items[1]["v_Data_b64"], json!("AAEC/w=="));
        // A key, whatever the table the tool states: only keys have a class. An attribute that is no
        // text is shown whole.
        assert_eq!(items[2]["table"], json!("keys"));
        assert_eq!(items[2]["klbl"], json!("ff01"));
        assert_eq!(doc["closed"], json!({ "inet:7": 1 }));
        // Not a keychain of an extraction: nothing.
        assert!(extraction_json(b"<plist></plist>").is_none());
    }

    /// The table the tool states is another's at times: every reader takes the one the item's attributes have.
    #[test]
    fn an_item_is_of_the_table_its_attributes_have() {
        let class_key = [3u8; 32];
        let keychain =
            |stated: &str, attributes: Vec<Vec<u8>>, change: &dyn Fn(&mut Dictionary)| {
                let mut item = entry_with(attributes, &spec(), &class_key);
                let entry = item.as_dictionary_mut().unwrap();
                entry.insert("table".into(), Value::String(stated.into()));
                change(entry);
                let classes = Dictionary::from_iter([("11", Value::Data(class_key.to_vec()))]);
                let root = Dictionary::from_iter([
                    (
                        "classKeyIdxToUnwrappedMetadataClassKey",
                        Value::Dictionary(classes),
                    ),
                    ("keychainEntries", Value::Array(vec![item])),
                ]);
                let mut bytes = Vec::new();
                Value::Dictionary(root)
                    .to_writer_binary(&mut bytes)
                    .unwrap();
                let json: Json = serde_json::from_slice(&extraction_json(&bytes).unwrap()).unwrap();
                (bytes, json["items"][0].clone())
            };
        let named = |more: Vec<Vec<u8>>| {
            let mut all = vec![
                der("acct", 0x0c, SPEC_ACCOUNT.as_bytes()),
                der("agrp", 0x0c, b"ABC.org.whispersystems.signal"),
            ];
            all.extend(more);
            all
        };
        // A generic password said to be an internet one still opens the application's database.
        let (bytes, item) = keychain("inet", named(vec![der("svce", 0x0c, b"GRDB")]), &|_| {});
        assert_eq!(item["table"], "genp");
        assert_eq!(key_spec(&bytes, "org.whispersystems.signal"), Some(spec()));
        // An attribute that is there and empty says nothing, nor does one called as our own field.
        let server = der("srvr", 0x0c, b"mail.example.org");
        let (_, item) = keychain("inet", named(vec![der("svce", 0x0c, b""), server]), &|_| {});
        assert_eq!(item["table"], "inet");
        let key = vec![der("kcls", 0x02, &[1]), der("table", 0x0c, b"genp")];
        let (_, item) = keychain("genp", named(key), &|_| {});
        assert_eq!(item["table"], "keys");
        // A secret that stays closed when its attributes open is said, unlike an item that has none.
        let (_, item) = keychain("genp", named(vec![]), &|entry| {
            entry.remove("data");
        });
        assert_eq!(item["acct"], SPEC_ACCOUNT);
        assert!(item.get("v_Data").is_some_and(Json::is_null));
        let (_, item) = keychain("genp", named(vec![]), &|entry| {
            let data = entry.get_mut("data").and_then(Value::as_dictionary_mut);
            let none = seal(&set(vec![]), &[5; 32]);
            data.unwrap().insert("ciphertext".into(), Value::Data(none));
        });
        assert_eq!(item["acct"], SPEC_ACCOUNT);
        assert!(item.get("v_Data").is_none());
    }

    #[test]
    fn the_der_dictionary_is_read_bounded() {
        let d = set(vec![der("a", 0x0c, b"x"), der("n", 0x02, &[1, 0])]);
        let m = dictionary(&d);
        assert_eq!(m["a"], (0x0c, b"x".to_vec()));
        assert_eq!(m["n"], (0x02, vec![1, 0]));
        // Every truncation and corruption ends the list, never a panic.
        for n in 0..d.len() {
            let _ = dictionary(&d[..n]);
            let mut bad = d.clone();
            bad[n] = bad[n].wrapping_add(0x55);
            let _ = dictionary(&bad);
        }
        assert!(dictionary(&[0x31, 0x84, 0xff, 0xff, 0xff, 0xff]).is_empty());
    }
}

/// A real Cellebrite keychain (`FORENSICS_CELLEBRITE_KEYCHAIN`): the items whose attributes hold
/// `FORENSICS_KEYCHAIN_WORD` (lower case), with the size of their secret.
#[test]
#[ignore]
fn real_cellebrite_items() {
    let (Ok(path), Ok(word)) = (
        std::env::var("FORENSICS_CELLEBRITE_KEYCHAIN"),
        std::env::var("FORENSICS_KEYCHAIN_WORD"),
    ) else {
        return;
    };
    let doc = plist::Value::from_file(path).unwrap();
    for item in super::cellebrite::items(&doc).unwrap() {
        let line = format!(
            "{} agrp={} svce={} acct={}",
            item.table,
            item.text("agrp"),
            item.text("svce"),
            item.text("acct")
        );
        let secret = item.secret();
        if line.to_lowercase().contains(&word) {
            println!("{line} secret {:?}", secret.as_ref().map(Vec::len));
            if std::env::var("SHOW").is_ok() {
                if let Some(v) = &secret {
                    println!(
                        "   {}",
                        String::from_utf8_lossy(&v[..v.len().min(300)]).escape_debug()
                    );
                    println!(
                        "   hex {}",
                        v.iter()
                            .take(64)
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    );
                }
            }
        }
    }
}

/// Which of the keychain's Zoom secrets opens an iPhone's `zoomus.enc.db` (`FORENSICS_ZOOM_DB`)?
#[test]
#[ignore]
fn real_zoom_ios_key_search() {
    use base64::Engine;
    let (Ok(path), Ok(db)) = (
        std::env::var("FORENSICS_CELLEBRITE_KEYCHAIN"),
        std::env::var("FORENSICS_ZOOM_DB"),
    ) else {
        return;
    };
    let doc = plist::Value::from_file(path).unwrap();
    let src =
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&db)).unwrap();
    let mut candidates: Vec<(String, Vec<u8>)> = Vec::new();
    for item in super::cellebrite::items(&doc).unwrap() {
        let (agrp, svce) = (item.text("agrp"), item.text("svce"));
        if !agrp.to_lowercase().contains("zoom") && !svce.to_lowercase().contains("zoom") {
            continue;
        }
        let Some(s) = item.secret() else { continue };
        let name = svce.clone();
        candidates.push((format!("{name} raw"), s.clone()));
        candidates.push((
            format!("{name} hex"),
            s.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .into_bytes(),
        ));
        candidates.push((
            format!("{name} b64"),
            base64::engine::general_purpose::STANDARD
                .encode(&s)
                .into_bytes(),
        ));
        if let Ok(t) = std::str::from_utf8(&s) {
            candidates.push((format!("{name} text-trim"), t.trim().as_bytes().to_vec()));
            if let Ok(d) = base64::engine::general_purpose::STANDARD.decode(t.trim()) {
                candidates.push((format!("{name} b64-decoded"), d));
            }
        }
    }
    // The secrets may themselves be wrapped: `DeviceSecureInformation` opened with a key the other
    // items give (AES-GCM or AES-CBC, an IV of 12 or 16 bytes in front), its plain text a passphrase.
    {
        use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
        use aes_gcm::aead::{
            consts::{U12, U16},
            Aead,
        };
        use aes_gcm::KeyInit;
        use sha2::{Digest, Sha256};
        let get = |name: &str| -> Option<Vec<u8>> {
            super::cellebrite::items(&doc)?
                .filter(|i| i.text("svce") == name)
                .find_map(super::cellebrite::Item::secret)
        };
        let dsi = get("us.zoom.videomeetings.DeviceSecureInformation").unwrap();
        let dai = get("us.zoom.videomeetings.DeviceAccountInformation").unwrap();
        let fp = get("us.zoom.videomeetings.HardwareFingerprint").unwrap();
        let mut keys: Vec<(String, Vec<u8>)> = Vec::new();
        let hex = |t: &[u8]| -> Option<Vec<u8>> {
            let t = std::str::from_utf8(t).ok()?;
            (0..t.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(t.get(i..i + 2)?, 16).ok())
                .collect()
        };
        if let Some(k) = hex(&dai) {
            keys.push(("dai-hex-bytes".into(), k));
        }
        for (n, v) in [("dai", &dai), ("fp", &fp)] {
            keys.push((format!("sha256({n})"), Sha256::digest(v).to_vec()));
            keys.push((
                format!("sha256(b64({n}))"),
                Sha256::digest(base64::engine::general_purpose::STANDARD.encode(v)).to_vec(),
            ));
            keys.push((
                format!("sha256({n}[..32])"),
                Sha256::digest(&v[..v.len().min(32)]).to_vec(),
            ));
            keys.push((format!("{n}[..32]"), v[..v.len().min(32)].to_vec()));
        }
        keys.push((
            "sha256(dai+fp)".into(),
            Sha256::digest([dai.clone(), fp.clone()].concat()).to_vec(),
        ));
        keys.push((
            "sha256(fp+dai)".into(),
            Sha256::digest([fp.clone(), dai.clone()].concat()).to_vec(),
        ));
        for (kn, key) in keys.iter().filter(|(_, k)| k.len() == 32) {
            for iv_len in [12usize, 16] {
                if dsi.len() <= iv_len + 16 {
                    continue;
                }
                let (iv, body) = dsi.split_at(iv_len);
                let mut plains: Vec<(String, Vec<u8>)> = Vec::new();
                if iv_len == 12 {
                    if let Ok(p) = aes_gcm::Aes256Gcm::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.try_into().unwrap(), body)
                    {
                        plains.push(("gcm12".into(), p));
                    }
                } else if let Ok(p) = aes_gcm::AesGcm::<aes::Aes256, U16>::new_from_slice(key)
                    .unwrap()
                    .decrypt(iv.try_into().unwrap(), body)
                {
                    plains.push(("gcm16".into(), p));
                }
                let _ = std::marker::PhantomData::<U12>;
                if iv_len == 16 && body.len() % 16 == 0 {
                    let mut buf = body.to_vec();
                    if let Ok(p) = cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                        .unwrap()
                        .decrypt_padded::<Pkcs7>(&mut buf)
                    {
                        plains.push(("cbc".into(), p.to_vec()));
                    }
                }
                for (mode, p) in plains {
                    println!(
                        "UNWRAPPED DSI with {kn} {mode} iv{iv_len}: {} bytes {:?}",
                        p.len(),
                        String::from_utf8_lossy(&p[..p.len().min(60)])
                    );
                    candidates.push((format!("DSI {kn} {mode}"), p.clone()));
                }
            }
        }
    }
    println!("{} candidates", candidates.len());
    for (name, key) in &candidates {
        for page in [1024usize, 4096] {
            for rounds in [4000u32, 64000, 256000] {
                if crate::sqlite::cipher::Cipher::open_passphrase(&src, key, rounds, page).is_ok() {
                    println!("OPENS: {name} page {page} rounds {rounds}");
                }
            }
        }
    }
    println!("done");
}

/// Snapchat's Memories (`FORENSICS_SNAP_GALLERY`: a `gallery.encrypteddb` with its `-wal`; the keychain
/// `FORENSICS_CELLEBRITE_KEYCHAIN`): does `egocipher.key.avoidkeyderivation` open it?
#[test]
#[ignore]
fn real_snapchat_gallery() {
    let (Ok(path), Ok(db)) = (
        std::env::var("FORENSICS_CELLEBRITE_KEYCHAIN"),
        std::env::var("FORENSICS_SNAP_GALLERY"),
    ) else {
        return;
    };
    let doc = plist::Value::from_file(path).unwrap();
    let ego = super::cellebrite::items(&doc)
        .unwrap()
        .filter(|i| i.text("acct") == "egocipher.key.avoidkeyderivation")
        .find_map(super::cellebrite::Item::secret)
        .expect("egocipher");
    let src: std::sync::Arc<dyn crate::datasource::DataSource> = std::sync::Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&db)).unwrap(),
    );
    let cipher = crate::sqlite::cipher::Cipher::open_v3(src.as_ref(), &ego, 1024);
    println!("open_v3: {:?}", cipher.as_ref().err());
    let cipher = cipher.unwrap();
    let wal = std::fs::read(format!("{db}-wal"))
        .ok()
        .and_then(|w| cipher.wal(&w));
    println!("wal {:?}", wal.as_ref().map(Vec::len));
    let wal_src = wal.map(|w| {
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(w))
            as std::sync::Arc<dyn crate::datasource::DataSource>
    });
    let plain = cipher.source(src);
    let d = crate::sqlite::Database::open(plain, wal_src).unwrap();
    for o in d.objects().unwrap() {
        if o.kind == "table" {
            let rows = crate::messenger::store_rows(&d, &o.name, None);
            println!("{} {}", o.name, rows.len());
            for r in rows.iter().take(2) {
                for c in r.columns() {
                    let v = format!("{:?}", r.get(c.as_str()));
                    println!("   {c} = {}", v.chars().take(100).collect::<String>());
                }
                println!("   --");
            }
            if std::env::var("IDS").is_ok() && o.name == "snap_key_iv" {
                for r in &rows {
                    println!(
                        "ID {:?} enc {:?}",
                        crate::sqlite::rows::text(r, "snap_id"),
                        crate::sqlite::rows::int(r, "ENCRYPTED")
                    );
                }
            }
        }
    }
}

/// Do Snapchat's Memories keys decrypt the cached files? (`FORENSICS_SNAP_GALLERY`,
/// `FORENSICS_CELLEBRITE_KEYCHAIN`, `FORENSICS_SNAP_DOCS`: the app's `Documents` folder.)
#[test]
#[ignore]
fn real_snapchat_memories_decrypt() {
    use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
    let (Ok(path), Ok(db), Ok(docs)) = (
        std::env::var("FORENSICS_CELLEBRITE_KEYCHAIN"),
        std::env::var("FORENSICS_SNAP_GALLERY"),
        std::env::var("FORENSICS_SNAP_DOCS"),
    ) else {
        return;
    };
    let doc = plist::Value::from_file(path).unwrap();
    let get = |acct: &str| {
        super::cellebrite::items(&doc)?
            .filter(|i| i.text("acct") == acct)
            .find_map(super::cellebrite::Item::secret)
    };
    let ego = get("egocipher.key.avoidkeyderivation").unwrap();
    let persisted = get("com.snapchat.keyservice.persistedkey").unwrap();
    // The master key and IV.
    let pdoc = plist::Value::from_reader(std::io::Cursor::new(&persisted[..])).unwrap();
    let ar = crate::keyed_archive::KeyedArchive::new(&pdoc).unwrap();
    let root = ar.get(ar.root().unwrap());
    let master = ar.data(ar.field(root, "masterKey")).unwrap().to_vec();
    let miv = ar
        .data(ar.field(root, "initializationVector"))
        .unwrap()
        .to_vec();
    println!("master {} iv {}", master.len(), miv.len());
    let src: std::sync::Arc<dyn crate::datasource::DataSource> = std::sync::Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&db)).unwrap(),
    );
    let cipher = crate::sqlite::cipher::Cipher::open_v3(src.as_ref(), &ego, 1024).unwrap();
    let wal = std::fs::read(format!("{db}-wal"))
        .ok()
        .and_then(|w| cipher.wal(&w));
    let wal_src = wal.map(|w| {
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(w))
            as std::sync::Arc<dyn crate::datasource::DataSource>
    });
    let d = crate::sqlite::Database::open(cipher.source(src), wal_src).unwrap();
    // The cache's claims by uuid.
    let cache = crate::sqlite::Database::open(
        std::sync::Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
                "{docs}/global_scoped/cachecontroller/cache_controller.db"
            )))
            .unwrap(),
        ),
        None,
    )
    .unwrap();
    let claims = crate::messenger::store_rows(&cache, "CACHE_FILE_CLAIM", None);
    let mut shown = 0;
    for r in crate::messenger::store_rows(&d, "snap_key_iv", None) {
        let id = crate::sqlite::rows::text(&r, "snap_id").unwrap_or_default();
        let enc = crate::sqlite::rows::int(&r, "encrypted") == Some(1);
        let blob = |c: &str| {
            crate::sqlite::rows::blob(&r, c)
                .map(<[u8]>::to_vec)
                .unwrap_or_default()
        };
        let (mut key, mut iv) = (blob("key"), blob("iv"));
        if enc {
            let mut k = key.clone();
            let _ = cbc::Decryptor::<aes::Aes256>::new_from_slices(&master, &miv)
                .unwrap()
                .decrypt_padded::<NoPadding>(&mut k);
            let mut v = iv.clone();
            let _ = cbc::Decryptor::<aes::Aes256>::new_from_slices(&master, &miv)
                .unwrap()
                .decrypt_padded::<NoPadding>(&mut v);
            // The script takes the first 32 / 16 bytes of the plain text.
            key = k[..32.min(k.len())].to_vec();
            iv = v[..16.min(v.len())].to_vec();
        }
        for c in &claims {
            let ext = crate::sqlite::rows::text(c, "EXTERNAL_KEY").unwrap_or_default();
            if !ext.to_lowercase().contains(&id.to_lowercase()) {
                continue;
            }
            let user = crate::sqlite::rows::text(c, "USER_ID").unwrap_or_default();
            let file = crate::sqlite::rows::text(c, "CACHE_KEY").unwrap_or_default();
            let path = if user.is_empty() {
                format!("{docs}/com.snap.file_manager_4_SCContent_/{file}")
            } else {
                format!("{docs}/com.snap.file_manager_3_SCContent_{user}/{file}")
            };
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let mut plain = bytes.clone();
            let ok = key.len() == 32
                && iv.len() == 16
                && bytes.len().is_multiple_of(16)
                && cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)
                    .unwrap()
                    .decrypt_padded::<NoPadding>(&mut plain)
                    .is_ok();
            println!("{id} ok {ok} enc {enc} key {} iv {} file {file} {} bytes: ct head {:02x?} plain head {:02x?}", key.len(), iv.len(), bytes.len(), &bytes[..8.min(bytes.len())], &plain[..16.min(plain.len())]);
            shown += 1;
        }
    }
    println!("{shown} files tried");
}

/// A real Cellebrite keychain (`FORENSICS_CELLEBRITE_KEYCHAIN`) written out as the `ios.keychain`
/// artefact reads it: items per table, secrets in the clear, what stayed closed.
#[test]
#[ignore]
fn real_cellebrite_keychain_as_json() {
    let Ok(path) = std::env::var("FORENSICS_CELLEBRITE_KEYCHAIN") else {
        return;
    };
    let t = std::time::Instant::now();
    let json = extraction_json(&std::fs::read(path).unwrap()).unwrap();
    let doc: Json = serde_json::from_slice(&json).unwrap();
    let mut tables = std::collections::BTreeMap::<String, (u32, u32, u32)>::new();
    for i in doc["items"].as_array().unwrap() {
        let e = tables
            .entry(i["table"].as_str().unwrap_or("").to_string())
            .or_default();
        e.0 += 1;
        match i["v_Data"].as_str() {
            Some(s) if s.starts_with("(binary ") => e.2 += 1,
            Some(_) => e.1 += 1,
            None => {}
        }
    }
    let joining: std::collections::BTreeSet<&str> = doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| matches!(i["table"].as_str(), Some("genp" | "inet" | "cert")))
        .filter_map(|i| i["v_Data"].as_str())
        .filter(|s| !s.starts_with("(binary ") && s.len() <= 64)
        .collect();
    println!(
        "{:?}: (items, text secrets, binary secrets) {tables:?}; closed {}; {} distinct secrets \
         would join the case's",
        t.elapsed(),
        doc["closed"],
        joining.len()
    );
}
