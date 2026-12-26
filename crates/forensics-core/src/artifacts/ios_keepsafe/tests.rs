use std::collections::HashMap;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;

const DOCS: &str = "/fs2/mobile/Containers/Data/Application/U1/Documents";
const SKEY: [u8; KEY_LEN] = [7; KEY_LEN];

/// A tiny MessagePack encoder for the test values (ints, strings, floats, nil, maps keyed by int).
enum M {
    I(i64),
    S(&'static str),
    F(f64),
    Nil,
    Map(Vec<(u8, M)>),
}

fn enc(v: &M, out: &mut Vec<u8>) {
    match v {
        M::Nil => out.push(0xc0),
        M::I(i) if (0..=127).contains(i) => out.push(*i as u8),
        M::I(i) => {
            out.push(0xd3);
            out.extend_from_slice(&i.to_be_bytes());
        }
        M::F(f) => {
            out.push(0xcb);
            out.extend_from_slice(&f.to_be_bytes());
        }
        M::S(s) => {
            out.push(0xa0 | s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        }
        M::Map(m) => {
            out.push(0x80 | m.len() as u8);
            for (k, val) in m {
                enc(&M::I(i64::from(*k)), out);
                enc(val, out);
            }
        }
    }
}

/// A RocksDB write-ahead log of the records, each a batch of one value of the default family (kind 1, as
/// the phone writes them).
fn wal(records: &[(String, M)]) -> Vec<u8> {
    wal_from(
        0,
        records.iter().map(|(k, v)| (k.clone(), Some(v))).collect(),
    )
}

/// A log whose sequence numbers start at `first`; `None` is a deletion (kind 0).
fn wal_from(first: u64, records: Vec<(String, Option<&M>)>) -> Vec<u8> {
    let mut out = Vec::new();
    for (seq, (key, value)) in records.iter().enumerate() {
        let mut batch = Vec::new();
        batch.extend_from_slice(&(first + seq as u64).to_le_bytes());
        batch.extend_from_slice(&1u32.to_le_bytes()); // count
        batch.push(u8::from(value.is_some()));
        batch.push(key.len() as u8); // key length (varint, < 128)
        batch.extend_from_slice(key.as_bytes());
        if let Some(value) = value {
            let mut v = Vec::new();
            enc(value, &mut v);
            batch.push(v.len() as u8); // value length (varint, < 128 here)
            batch.extend(v);
        }
        // One full log record (type 1); the CRC is not checked.
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(batch.len() as u16).to_le_bytes());
        out.push(1);
        out.extend(batch);
    }
    out
}

fn seal_picture(plain: &[u8]) -> Vec<u8> {
    use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};
    let iv = [3u8; 16];
    let pad = (16 - plain.len() % 16) % 16;
    let mut body = plain.to_vec();
    body.extend(std::iter::repeat_n(0u8, pad));
    let len = body.len();
    cbc::Encryptor::<aes::Aes128>::new_from_slices(&SKEY, &iv)
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut body, len)
        .unwrap();
    let mut out = vec![pad as u8];
    out.extend_from_slice(&iv);
    out.extend(body);
    out
}

fn album(id: &str, name: &'static str, pass: M) -> (String, M) {
    (
        format!("tb#primary##k~|{id}"),
        M::Map(vec![(
            3,
            M::Map(vec![
                (20, M::S(name)),
                (33, M::S(name)),
                (31, pass),
                (21, M::I(1_700_000_100)),
                (22, M::I(1_700_000_000)),
                (24, M::I(1)),
            ]),
        )]),
    )
}

fn picture(id: &'static str, name: &'static str, album_id: &'static str) -> (String, M) {
    (
        format!("tb#primary##k~|{id}"),
        M::Map(vec![
            (7, M::Map(vec![(30, M::S("public.jpeg"))])),
            (
                3,
                M::Map(vec![
                    (20, M::S(name)),
                    (32, M::S(album_id)),
                    (21, M::I(1_700_000_300)),
                    (22, M::I(1_600_000_000)),
                    (51, M::F(48.75)),
                    (52, M::F(2.5)),
                ]),
            ),
        ]),
    )
}

fn blob(id: &'static str) -> (String, M) {
    (
        format!("tb#primary##k~|{id}:100"),
        M::Map(vec![(
            3,
            M::Map(vec![
                (34, M::I(640)),
                (35, M::I(480)),
                (10, M::S("image/jpeg")),
                (31, M::I(12345)),
                (30, M::S("abc123")),
            ]),
        )]),
    )
}

fn run(files: HashMap<String, Vec<u8>>, log: Vec<u8>) -> Vec<NewArtifact> {
    let sibling = |p: &str| -> Option<Arc<dyn DataSource>> {
        files
            .get(p)
            .map(|b| Arc::new(BytesSource::new(b.clone())) as Arc<dyn DataSource>)
    };
    read(&Input {
        path: &format!("{DOCS}/rdb/000003.log"),
        source: Arc::new(BytesSource::new(log)),
        sibling: &sibling,
    })
    .unwrap()
}

fn field(r: &NewArtifact, k: &str) -> Option<String> {
    r.data.get(k).and_then(|v| v.as_str()).map(str::to_string)
}

#[test]
fn the_vault_lists_its_albums_and_pictures_with_their_dates_place_and_files() {
    let log = wal(&[
        album(
            "ALB1",
            "My Private Album",
            M::S("$2b$04$abcdefghijklmnopqrstuvwx"),
        ),
        picture("Hk12S", "IMG_fun.jpeg", "ALB1"),
        blob("Hk12S"),
    ]);
    let mut files = HashMap::new();
    files.insert(format!("{DOCS}/skey.data"), SKEY.to_vec());
    // The picture's files are in the volume (subdir = first two letters, lower case).
    files.insert(
        format!("{DOCS}/primary/hk/Hk12S:100"),
        seal_picture(b"\xff\xd8\xffdata"),
    );
    files.insert(
        format!("{DOCS}/primary/hk/Hk12S:100.thumb"),
        seal_picture(b"\xff\xd8thumb"),
    );
    let rows = run(files, log);
    let entry = |e: &str| -> Vec<&NewArtifact> {
        rows.iter()
            .filter(|r| field(r, "vault_entry").as_deref() == Some(e))
            .collect()
    };
    let vault = entry("vault")[0];
    assert!(field(vault, "state").unwrap().contains("opened"));
    let a = entry("album")[0];
    assert_eq!(field(a, "album").as_deref(), Some("My Private Album"));
    // The passcode is a bcrypt hash: shown as hashed, never in the clear.
    assert_eq!(field(a, "password").as_deref(), Some("(hashed)"));
    assert_eq!(a.occurred.as_deref(), Some("2023-11-14 22:13:20"));
    let p = entry("picture")[0];
    assert_eq!(field(p, "album").as_deref(), Some("My Private Album"));
    assert_eq!(field(p, "original_name").as_deref(), Some("IMG_fun.jpeg"));
    assert_eq!(field(p, "dimensions").as_deref(), Some("640 x 480"));
    assert_eq!(field(p, "mime_type").as_deref(), Some("image/jpeg"));
    assert_eq!(field(p, "sha1").as_deref(), Some("abc123"));
    assert_eq!(
        field(p, "coordinates").as_deref(),
        Some("48.750000, 2.500000")
    );
    assert_eq!(field(p, "added").as_deref(), Some("2023-11-14 22:18:20"));
    assert_eq!(
        field(p, "file").as_deref(),
        Some(format!("{DOCS}/primary/hk/Hk12S:100").as_str())
    );
    assert!(field(p, "thumbnail").is_some());
    // The preview is not in the volume: not named.
    assert!(field(p, "preview_file").is_none());
    assert_eq!(
        field(p, "vault_key").as_deref(),
        Some("07070707070707070707070707070707")
    );
}

#[test]
fn a_base_that_is_not_keepsafes_or_has_no_key_is_handled() {
    // Another app's RocksDB (no `tb#primary#` keys): no rows at all.
    let other = wal(&[("tb#other##k~|x".to_string(), M::Map(vec![(1, M::I(1))]))]);
    assert!(run(HashMap::new(), other).is_empty());
    // KeepSafe's base but no skey: the vault says it is locked, the albums still listed.
    let log = wal(&[album("ALB1", "Hidden", M::Nil)]);
    let rows = run(HashMap::new(), log);
    let vault = rows
        .iter()
        .find(|r| field(r, "vault_entry").as_deref() == Some("vault"))
        .unwrap();
    assert!(field(vault, "state").unwrap().contains("locked"));
    assert!(rows
        .iter()
        .any(|r| field(r, "album").as_deref() == Some("Hidden")));
}

#[test]
fn a_damaged_log_never_panics() {
    let log = wal(&[picture("Hk12S", "IMG.jpeg", "ALB1"), blob("Hk12S")]);
    let mut files = HashMap::new();
    files.insert(format!("{DOCS}/skey.data"), SKEY.to_vec());
    for cut in [0, 7, 20, log.len().saturating_sub(1)] {
        let _ = run(files.clone(), log[..cut].to_vec());
    }
    let mut flipped = log.clone();
    for i in (0..flipped.len()).step_by(7) {
        flipped[i] ^= 0x5a;
    }
    let _ = run(files, flipped);
}

/// A real vault (`FORENSICS_KEEPSAFE_DOCS`: its `Documents` folder): every row, and each picture opened.
#[test]
#[ignore]
fn real_keepsafe() {
    let Ok(docs) = std::env::var("FORENSICS_KEEPSAFE_DOCS") else {
        return;
    };
    // Find the rdb log.
    let log_path = std::fs::read_dir(format!("{docs}/rdb"))
        .unwrap()
        .filter_map(|e| Some(e.ok()?.path()))
        .find(|p| p.extension().is_some_and(|x| x == "log"))
        .unwrap();
    let source: Arc<dyn DataSource> =
        Arc::new(crate::datasource::file_source::FileDataSource::open(&log_path).unwrap());
    let docs2 = docs.clone();
    let sibling = move |p: &str| -> Option<Arc<dyn DataSource>> {
        // The reader asks for absolute volume paths under DOCS; map DOCS back to the real folder.
        let real = p.replacen(DOCS, &docs2, 1);
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&real))
            .ok()
            .map(|s| Arc::new(s) as Arc<dyn DataSource>)
    };
    let rows = read(&Input {
        path: &format!(
            "{DOCS}/rdb/{}",
            log_path.file_name().unwrap().to_string_lossy()
        ),
        source,
        sibling: &sibling,
    })
    .unwrap();
    for r in &rows {
        println!("{:?} {:?} {:?}", r.occurred, r.title, r.data);
    }
}

#[test]
fn the_newest_log_is_read_with_the_older_ones_and_an_older_one_gives_nothing() {
    // Log 3: the album and two pictures; log 5: one picture deleted.
    let (alb, a, b) = (
        album("ALB1", "Vacances", M::Nil),
        picture("Aa111", "IMG_a.jpeg", "ALB1"),
        picture("Bb222", "IMG_b.jpeg", "ALB1"),
    );
    let old = wal_from(
        0,
        vec![
            (alb.0.clone(), Some(&alb.1)),
            (a.0.clone(), Some(&a.1)),
            (b.0.clone(), Some(&b.1)),
        ],
    );
    let new = wal_from(100, vec![(b.0.clone(), None)]);
    let sibling_files = |old: &Vec<u8>, new: &Vec<u8>| {
        let mut f = HashMap::new();
        f.insert("000003.log".to_string(), old.clone());
        f.insert("000005.log".to_string(), new.clone());
        f
    };
    let read_as = |name: &str, log: Vec<u8>| {
        let files = sibling_files(&old, &new);
        let sibling = |p: &str| -> Option<Arc<dyn DataSource>> {
            files
                .get(p)
                .map(|b| Arc::new(BytesSource::new(b.clone())) as Arc<dyn DataSource>)
        };
        read(&Input {
            path: &format!("{DOCS}/rdb/{name}"),
            source: Arc::new(BytesSource::new(log)),
            sibling: &sibling,
        })
        .unwrap()
    };
    // The older log: a newer one exists, it reads the base.
    assert!(read_as("000003.log", old.clone()).is_empty());
    // The newest: both logs, the deletion applied, the picture still finds its album.
    let rows = read_as("000005.log", new.clone());
    let pictures: Vec<&NewArtifact> = rows
        .iter()
        .filter(|r| field(r, "vault_entry").as_deref() == Some("picture"))
        .collect();
    assert_eq!(pictures.len(), 1);
    assert_eq!(
        field(pictures[0], "original_name").as_deref(),
        Some("IMG_a.jpeg")
    );
    assert_eq!(field(pictures[0], "album").as_deref(), Some("Vacances"));
}

/// A real vault's pictures (`FORENSICS_KEEPSAFE_DOCS`), opened as the browser opens them once the case holds
/// the vault's key -- marked as KeepSafe's, so each file must turn into a picture or a video.
#[test]
#[ignore]
fn real_keepsafe_pictures_open() {
    let Ok(docs) = std::env::var("FORENSICS_KEEPSAFE_DOCS") else {
        return;
    };
    let _keys = crate::crypto::attachment_keys::test_lock();
    let key = std::fs::read(format!("{docs}/skey.data")).unwrap();
    let mut files = Vec::new();
    for sub in std::fs::read_dir(format!("{docs}/primary"))
        .unwrap()
        .flatten()
    {
        for f in std::fs::read_dir(sub.path()).unwrap().flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".md") {
                files.push((name, f.path()));
            }
        }
    }
    crate::crypto::attachment_keys::set_all(files.iter().map(|(n, _)| {
        (
            n.clone(),
            crate::crypto::attachment_keys::Entry {
                key: key.clone(),
                size: 0,
                title: None,
                block: None,
                app: Some("KeepSafe"),
                encoding: None,
            },
        )
    }));
    let mut opened = 0;
    for (name, path) in &files {
        let src: Arc<dyn DataSource> =
            Arc::new(crate::datasource::file_source::FileDataSource::open(path).unwrap());
        let fs = crate::filesystem::embedded::open(src, Some(name)).unwrap();
        if let Some(fs) = fs {
            let e = &fs.read_dir("/").unwrap()[0];
            let plain = fs
                .open_entry(&format!("/{}", e.name), Some(&e.address))
                .unwrap();
            println!(
                "{name}: {} bytes {:02x?}",
                plain.len(),
                plain.read_range(0..4).unwrap()
            );
            opened += 1;
        } else {
            println!("{name}: not opened");
        }
    }
    println!("{opened} of {} opened", files.len());
    crate::crypto::attachment_keys::clear();
}
