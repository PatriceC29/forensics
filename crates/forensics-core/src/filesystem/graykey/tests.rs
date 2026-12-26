use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::filesystem::FileSystemRegistry;
use crate::messenger::ios_keychain;

const UDID: &str = "00008140-0000000000000001";

/// A ZIP of stored entries (`name`, content), each with the extra fields GrayKey writes.
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let field = |id: &[u8; 2], data: &[u8]| {
        let mut f = id.to_vec();
        f.extend((data.len() as u16).to_le_bytes());
        f.extend(data);
        f
    };
    let mut extra = Vec::new();
    // Modified 2026-01-02 03:04:05, accessed a second later, changed two, created a day before.
    let mut ut = vec![0x0F];
    for t in [
        1_767_323_045u32,
        1_767_323_046,
        1_767_323_047,
        1_767_236_645,
    ] {
        ut.extend(t.to_le_bytes());
    }
    extra.extend(field(b"UT", &ut));
    extra.extend(field(b"ux", &[1, 4, 0xF5, 1, 0, 0, 4, 0xF6, 1, 0, 0]));
    let mut inode = 77u64.to_le_bytes().to_vec();
    inode.extend([0; 12]);
    extra.extend(field(b"IN", &inode));
    extra.extend(field(b"MD", &[0xAB; 16]));
    let mut gk = vec![1, 3];
    gk.extend(3u32.to_le_bytes());
    gk.extend(2u32.to_le_bytes());
    for pair in [&b"com.example.a\0text"[..], &b"com.example.b\0\x01\x02"[..]] {
        gk.extend((pair.len() as u32).to_le_bytes());
        gk.extend(pair);
    }
    extra.extend(field(b"GK", &gk));

    crate::filesystem::archive::zip::tests::stored(entries, &extra)
}

fn keychain() -> Vec<u8> {
    let mut item = plist::Dictionary::new();
    for (k, v) in [
        ("acct", ios_keychain::SPEC_ACCOUNT),
        ("agrp", "TEAM.org.whispersystems.signal"),
    ] {
        item.insert(k.into(), v.into());
    }
    item.insert("v_Data".into(), plist::Value::Data(vec![7; 48]));
    let mut items = vec![plist::Value::Dictionary(item)];
    for secret in ["hunter2", "hunter2", &"t".repeat(65)] {
        let mut item = plist::Dictionary::new();
        item.insert("acct".into(), "someone".into());
        item.insert(
            "v_Data".into(),
            plist::Value::Data(secret.as_bytes().to_vec()),
        );
        items.push(plist::Value::Dictionary(item));
    }
    let mut top = plist::Dictionary::new();
    top.insert("genp".into(), plist::Value::Array(items));
    let mut out = Vec::new();
    plist::Value::Dictionary(top)
        .to_writer_binary(&mut out)
        .unwrap();
    out
}

fn names(list: Vec<crate::filesystem::DirEntry>) -> Vec<String> {
    list.into_iter().map(|e| e.name).collect()
}

const STORE: &str = "/private/var/mobile/Containers/Shared/AppGroup/U/grdb/signal.sqlite";

/// A folder with an extraction, another device's archive and a file of the examiner's.
fn folder() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let put = |n: String, b: &[u8]| std::fs::write(d.path().join(n), b).unwrap();
    put(format!("{UDID}-fs-full.zip"), &zip(&[(STORE, b"db")]));
    put(format!("{UDID}_keychain.plist"), &keychain());
    put(format!("{UDID}_report.pdf"), b"%PDF");
    put("other.zip".into(), &zip(&[("a.txt", b"a")]));
    put("notes.txt".into(), b"private");
    put(".DS_Store".into(), b"");
    d
}

#[test]
fn the_files_of_a_folder_are_sorted_by_device() {
    let d = folder();
    let (found, others) = in_folder(d.path()).unwrap();
    assert_eq!(
        found,
        [Extraction {
            id: UDID.into(),
            zips: vec![format!("{UDID}-fs-full.zip")],
            beside: vec![
                format!("{UDID}_keychain.plist"),
                format!("{UDID}_report.pdf")
            ],
        }]
    );
    assert_eq!(others, ["notes.txt", "other.zip"]);
    // An archive no file of secrets names is an archive like any other.
    assert_eq!(of_zip(&d.path().join("other.zip")), None);
    // An identifier that starts another: each keeps its own files.
    let n = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (found, others) = sort(n(&[
        "R1-2_files_full.zip",
        "R1-2_keystore.json",
        "R1_files_full.zip",
        "R1_keystore.json",
        "R9_keychain.plist",
    ]));
    assert_eq!(found[0].zips, ["R1-2_files_full.zip"]);
    assert_eq!(found[1].zips, ["R1_files_full.zip"]);
    // Secrets with no archive: no extraction.
    assert_eq!(others, ["R9_keychain.plist"]);
    assert!(is_keychain(&format!("{UDID}_keychain.plist")));
    assert!(!is_keychain("my_keychain.plist") && !is_keychain("_keychain.plist"));
}

#[test]
fn the_volume_of_the_zip_lists_the_keychain_beside_it() {
    let d = folder();
    let mount = |name: &str| {
        let source = FileDataSource::open(&d.path().join(name)).unwrap();
        FileSystemRegistry::with_defaults()
            .mount(Arc::new(source))
            .unwrap()
            .unwrap()
    };
    let fs = mount(&format!("{UDID}-fs-full.zip"));
    assert_eq!(names(fs.read_dir("/").unwrap()), ["private", "_GrayKey"]);
    let beside = fs.read_dir(DIR).unwrap();
    assert_eq!(beside.len(), 2);
    // By its address alone, as a treatment opens it; the rest of the folder stays out of reach.
    let f = fs.open_entry("/__x__", Some(&beside[0].address)).unwrap();
    assert_eq!(f.read_range(0..f.len()).unwrap(), keychain());
    // By its path, as the messengers do.
    let by_path = fs.open_file(&format!("{DIR}/{}", beside[0].name)).unwrap();
    assert_eq!(by_path.len(), f.len());
    for path in ["/_GrayKey/notes.txt", "/_GrayKey/../notes.txt"] {
        assert!(fs.open_file(path).is_err(), "{path}");
    }
    assert!(fs.open_entry("/x", Some("g0!host:/notes.txt")).is_err());

    // The keychain is found from the store it opens.
    let found = ios_keychain::files_for(fs.as_ref(), STORE);
    assert_eq!(found, [format!("{DIR}/{UDID}_keychain.plist")]);
    assert_eq!(
        ios_keychain::key_spec(&keychain(), "org.whispersystems.signal"),
        Some(vec![7; 48])
    );

    // What the case gets of it when the volume opens: the text secrets, neither a binary one nor one
    // too long to be a password.
    let (passwords, certificates) =
        crate::case::windows_artifacts::phone_keychain_secrets(fs.as_ref(), "phone");
    assert_eq!(passwords, ["hunter2"]);
    assert!(certificates.is_empty());

    // What GrayKey's own fields say: in the row (dates), and on demand.
    let dir = STORE.rsplit_once('/').unwrap().0;
    let e = fs.read_dir(dir).unwrap().remove(0);
    assert_eq!(e.modified.as_deref(), Some("2026-01-02 03:04:05"));
    assert_eq!(e.accessed.as_deref(), Some("2026-01-02 03:04:06"));
    assert_eq!(e.created.as_deref(), Some("2026-01-01 03:04:05"));
    let said: Vec<(String, String)> = fs
        .extra_metadata(STORE, Some(&e.address))
        .unwrap()
        .into_iter()
        .map(|m| (m.label, m.value))
        .collect();
    let said: Vec<(&str, &str)> = said.iter().map(|(a, b)| (&a[..], &b[..])).collect();
    assert_eq!(
        said,
        [
            ("Inode change time", "2026-01-02 03:04:07"),
            ("Owner UID", "501"),
            ("Group GID", "502"),
            ("Inode", "77"),
            ("MD5 (GrayKey)", "abababababababababababababababab"),
            ("Data protection class", "3 (C: until first unlock)"),
            ("com.example.a", "text"),
            ("com.example.b", "\u{1}\u{2}"),
        ]
    );

    // Another archive of the same folder shows nothing of it.
    assert_eq!(names(mount("other.zip").read_dir("/").unwrap()), ["a.txt"]);
}

/// Each byte of the extra fields changed or cut, whatever they then claim: no panic, no large allocation.
#[test]
fn damaged_extra_fields_never_panic() {
    let good = zip(&[("a", b"a")]);
    let open = |bytes: Vec<u8>| {
        let source = crate::datasource::memory::BytesSource::new(bytes);
        let Ok(Some(fs)) = crate::filesystem::archive::zip::open(Arc::new(source)) else {
            return;
        };
        for e in fs.read_dir("/").unwrap_or_default() {
            let _ = fs.extra_metadata(&e.name, Some(&e.address));
        }
    };
    for i in 0..good.len() {
        for value in [0, 1, 0x7F, 0xFF] {
            let mut bad = good.clone();
            bad[i] = value;
            open(bad);
        }
        open(good[i..].to_vec());
        open(good[..i].to_vec());
    }
}

/// A real extraction (`FORENSICS_GRAYKEY`: its folder): counts and times, never a secret.
#[test]
#[ignore]
fn real_graykey_extraction() {
    let Ok(folder) = std::env::var("FORENSICS_GRAYKEY") else {
        return;
    };
    let folder = Path::new(&folder);
    let (found, others) = in_folder(folder).unwrap();
    println!(
        "{} extraction(s), {} other file(s)",
        found.len(),
        others.len()
    );
    let zip = folder.join(&found[0].zips[0]);
    let t = std::time::Instant::now();
    let source = FileDataSource::open(&zip).unwrap();
    let fs = FileSystemRegistry::with_defaults()
        .mount(Arc::new(source))
        .unwrap()
        .unwrap();
    println!("mounted in {:?}", t.elapsed());
    if let Ok(o) = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
    {
        println!("rss {} KiB", String::from_utf8_lossy(&o.stdout).trim());
    }
    for p in fs.info().unwrap().properties {
        println!("  {} {:?}", p.key, p.value);
    }
    let sms = "/private/var/mobile/Library/SMS";
    for e in fs.read_dir(sms).unwrap().iter().filter(|e| !e.is_dir) {
        println!(
            "{} {} c {:?} m {:?} a {:?}",
            e.name, e.logical_size, e.created, e.modified, e.accessed
        );
        let path = format!("{sms}/{}", e.name);
        for m in fs.extra_metadata(&path, Some(&e.address)).unwrap() {
            println!("    {} = {}", m.label, m.value);
        }
        // The bytes are those GrayKey hashed.
        if e.name == "sms.db" {
            use md5::Digest;
            let f = fs.open_entry(&path, Some(&e.address)).unwrap();
            println!(
                "    md5 {:x}",
                md5::Md5::digest(f.read_range(0..f.len()).unwrap())
            );
        }
    }
    let chain = ios_keychain::files_for(fs.as_ref(), &format!("{sms}/sms.db"));
    let source: Arc<dyn crate::datasource::DataSource> =
        Arc::from(fs.open_file(&chain[0]).unwrap());
    let bytes = source.read_range(0..source.len()).unwrap();
    println!(
        "Signal's key: {}",
        ios_keychain::key_spec(&bytes, "org.whispersystems.signal").is_some()
    );
    let t = std::time::Instant::now();
    let input = crate::artifacts::Input {
        path: &chain[0],
        source,
        sibling: &|_| None,
    };
    let rows = crate::artifacts::read(
        crate::artifacts::classify(&chain[0]).unwrap(),
        &input,
        &["ios.keychain"].into(),
        &Default::default(),
    )
    .unwrap();
    let mut n = std::collections::BTreeMap::<String, [usize; 4]>::new();
    for r in &rows {
        let has = |k: &str| usize::from(r.data.get(k).is_some_and(|v| !v.is_null()));
        let e = n
            .entry(r.data["kind"].as_str().unwrap_or("").to_string())
            .or_default();
        for (e, k) in e
            .iter_mut()
            .zip(["kind", "secret", "certificate_der", "private_key_der"])
        {
            *e += has(k);
        }
    }
    println!("keychain in {:?}: {n:?}", t.elapsed());
    let (passwords, certificates) =
        crate::case::windows_artifacts::phone_keychain_secrets(fs.as_ref(), "phone");
    println!(
        "to the case: {} passwords, {} certificates",
        passwords.len(),
        certificates.len()
    );
    let last = rows.last().unwrap();
    println!("{:?} dated {:?}", last.data, rows[0].occurred);
}
