//! A database made by SQLite (80 bytes reserved per page, as SQLCipher 4
//! leaves), sealed here the way SQLCipher seals it, then opened by the reader:
//! the rows come back, a wrong key is told apart from a plain file, and the
//! write-ahead log's frames are decrypted and re-chained.

use aes::cipher::BlockModeEncrypt;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::sqlite::Database;

const KEY: [u8; 32] = [7; 32];
const SALT_BYTES: [u8; 16] = *b"0123456789abcdef";

fn plain_database(dir: &std::path::Path, wal: bool) -> (rusqlite::Connection, std::path::PathBuf) {
    let path = dir.join("a.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("PRAGMA page_size = 4096;").unwrap();
    // 80 bytes at each page's end for the IV and the HMAC; before the first write.
    let mut reserve: i32 = RESERVE as i32;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            con.handle(),
            c"main".as_ptr(),
            38,
            std::ptr::from_mut(&mut reserve).cast(),
        )
    };
    assert_eq!(rc, 0);
    if wal {
        con.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
    }
    con.execute_batch("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);")
        .unwrap();
    for i in 1..=200 {
        con.execute(
            "INSERT INTO messages (body) VALUES (?1)",
            [format!("message number {i}")],
        )
        .unwrap();
    }
    (con, path)
}

fn seal_page(plain: &[u8], number: u32, iv_seed: u8) -> Vec<u8> {
    let cipher = Cipher::sqlcipher(KEY);
    let start = if number == 1 { SALT } else { 0 };
    let end = PAGE_SIZE - RESERVE;
    let iv = [iv_seed; IV];
    let mut body = plain[start..end].to_vec();
    let len = body.len();
    cbc::Encryptor::<aes::Aes256>::new_from_slices(&KEY, &iv)
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut body, len)
        .unwrap();
    let mut out = Vec::new();
    if number == 1 {
        out.extend_from_slice(&SALT_BYTES);
    }
    out.extend_from_slice(&body);
    out.extend_from_slice(&iv);
    let hmac_key = cipher.hmac_key(&SALT_BYTES);
    let mut mac = Hmac::<Sha512>::new_from_slice(&hmac_key).unwrap();
    mac.update(&out[SALT_BYTES.len() * (number == 1) as usize..]);
    mac.update(&number.to_le_bytes());
    out.extend_from_slice(&mac.finalize().into_bytes());
    assert_eq!(out.len(), PAGE_SIZE);
    out
}

fn seal_database(plain: &[u8]) -> Vec<u8> {
    plain
        .chunks(PAGE_SIZE)
        .enumerate()
        .flat_map(|(i, p)| seal_page(p, i as u32 + 1, i as u8 + 1))
        .collect()
}

/// The log with each frame's page sealed and the chain recomputed over what
/// is now in the file, as SQLCipher's pager does.
fn seal_wal(plain: &[u8]) -> Vec<u8> {
    let big = be32(plain, 0).unwrap() == 0x377f_0683;
    let mut out = plain[..32].to_vec();
    let mut s = wal_checksum(&plain[..24], 0, 0, big);
    for (i, frame) in plain[32..].chunks_exact(24 + PAGE_SIZE).enumerate() {
        let number = be32(frame, 0).unwrap();
        let page = seal_page(&frame[24..], number, (i as u8).wrapping_add(0x80));
        s = wal_checksum(&frame[..8], s.0, s.1, big);
        s = wal_checksum(&page, s.0, s.1, big);
        out.extend_from_slice(&frame[..16]);
        out.extend_from_slice(&s.0.to_be_bytes());
        out.extend_from_slice(&s.1.to_be_bytes());
        out.extend_from_slice(&page);
    }
    out
}

fn bodies(db: &Database) -> Vec<String> {
    let t = db.table("messages").unwrap().unwrap();
    let mut rows = Vec::new();
    db.scan(t.root, &mut |_, v| {
        rows.push(v[1].as_text().unwrap().to_string());
        true
    })
    .unwrap();
    rows
}

/// Every page is authenticated, not only the first: a page altered after it
/// (a message changed, the structure intact) is refused, never read.
#[test]
fn a_page_altered_after_the_first_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (con, path) = plain_database(dir.path(), false);
    drop(con);
    let mut sealed = seal_database(&std::fs::read(&path).unwrap());
    assert!(sealed.len() > 3 * PAGE_SIZE);
    sealed[2 * PAGE_SIZE + 100] ^= 1; // page 3's ciphertext
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed));
    let cipher = Cipher::open(src.as_ref(), &KEY).unwrap();
    let plain = cipher.source(src);
    assert!(plain.read_range(0..PAGE_SIZE as u64).is_ok());
    let err = plain
        .read_range(2 * PAGE_SIZE as u64..3 * PAGE_SIZE as u64)
        .unwrap_err();
    assert!(err.to_string().contains("HMAC"), "{err}");
}

#[test]
fn a_sealed_database_reads_back_and_a_wrong_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (con, path) = plain_database(dir.path(), false);
    drop(con);
    let sealed = seal_database(&std::fs::read(&path).unwrap());
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed));

    let cipher = Cipher::open(src.as_ref(), &KEY).unwrap();
    let db = Database::open(cipher.source(src.clone()), None).unwrap();
    let rows = bodies(&db);
    assert_eq!(rows.len(), 200);
    assert_eq!(rows[199], "message number 200");

    assert_eq!(
        Cipher::open(src.as_ref(), &[8; 32]).err(),
        Some(CipherError::WrongKey)
    );
    let plain: Arc<dyn DataSource> = Arc::new(BytesSource::new(std::fs::read(&path).unwrap()));
    assert_eq!(
        Cipher::open(plain.as_ref(), &KEY).err(),
        Some(CipherError::NotSqlCipher)
    );
}

#[test]
fn the_write_ahead_log_of_a_sealed_database_is_applied() {
    let dir = tempfile::tempdir().unwrap();
    let (con, path) = plain_database(dir.path(), true);
    // The 200 rows are in the log, the main file is still the empty one: a
    // checkpoint here would hide what the log is for.
    let main = std::fs::read(&path).unwrap();
    let wal = std::fs::read(path.with_extension("db-wal")).unwrap();
    drop(con);
    assert!(wal.len() > 32 + 24 + PAGE_SIZE);

    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal_database(&main)));
    let sealed_wal = seal_wal(&wal);
    let cipher = Cipher::open(src.as_ref(), &KEY).unwrap();
    let plain_wal = cipher.wal(&sealed_wal).unwrap();
    assert_eq!(plain_wal, wal);

    let wal_src: Arc<dyn DataSource> = Arc::new(BytesSource::new(plain_wal));
    let db = Database::open(cipher.source(src), Some(wal_src)).unwrap();
    assert_eq!(bodies(&db).len(), 200);
}

#[test]
fn a_log_broken_in_the_middle_ends_there() {
    let dir = tempfile::tempdir().unwrap();
    let (con, path) = plain_database(dir.path(), true);
    let wal = std::fs::read(path.with_extension("db-wal")).unwrap();
    drop(con);
    let mut sealed = seal_wal(&wal);
    let cipher = Cipher::sqlcipher(KEY);
    // A byte flipped in the second frame: the first is kept, nothing after it.
    let frame = 24 + PAGE_SIZE;
    sealed[32 + frame + 100] ^= 1;
    let kept = cipher.wal(&sealed).unwrap();
    assert_eq!(kept.len(), 32 + frame);
    assert_eq!(cipher.wal(&sealed[..20]), None);
}

/// A real Zoom database (`FORENSICS_ZOOM_DB`: `zoomus.enc.db`, `FORENSICS_ZOOM_KEY`:
/// its passphrase): written plain to `FORENSICS_ZOOM_OUT` to look at its schema.
#[test]
#[ignore]
fn real_zoom_database() {
    let (Ok(db), Ok(key), Ok(out)) = (
        std::env::var("FORENSICS_ZOOM_DB"),
        std::env::var("FORENSICS_ZOOM_KEY"),
        std::env::var("FORENSICS_ZOOM_OUT"),
    ) else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&db)).unwrap(),
    );
    let cipher = Cipher::open_passphrase(src.as_ref(), key.as_bytes(), 4000, 1024).unwrap();
    let plain = cipher.source(src);
    std::fs::write(out, plain.read_range(0..plain.len()).unwrap()).unwrap();
}

/// A database keyed with a passphrase, 1 024-byte pages and 4 000 rounds (as
/// Zoom keys its own): the key is PBKDF2-HMAC-SHA-512 of the passphrase with
/// the file's salt; a wrong passphrase is told apart.
#[test]
fn a_passphrase_and_small_pages_open_the_database() {
    const PS: usize = 1024;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("z.db");
    {
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch("PRAGMA page_size = 1024;").unwrap();
        let mut reserve: i32 = RESERVE as i32;
        let rc = unsafe {
            rusqlite::ffi::sqlite3_file_control(
                con.handle(),
                c"main".as_ptr(),
                38,
                std::ptr::from_mut(&mut reserve).cast(),
            )
        };
        assert_eq!(rc, 0);
        con.execute_batch("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);")
            .unwrap();
        for i in 1..=60 {
            con.execute(
                "INSERT INTO messages (body) VALUES (?1)",
                [format!("message number {i}")],
            )
            .unwrap();
        }
    }
    let plain = std::fs::read(&path).unwrap();
    let passphrase = b"QUJDREVGR0hJSktM";
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha512>(passphrase, &SALT_BYTES, 4000, &mut key);
    let cipher = Cipher {
        key,
        scheme: Scheme::SqlCipher4,
        page_size: PS,
        plain_header: 0,
        mac_key: None,
    };
    let mut sealed = Vec::new();
    for (i, page) in plain.chunks(PS).enumerate() {
        let number = i as u32 + 1;
        let start = if number == 1 { SALT } else { 0 };
        let iv = [number as u8; IV];
        let mut body = page[start..PS - RESERVE].to_vec();
        let len = body.len();
        cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded::<NoPadding>(&mut body, len)
            .unwrap();
        let mut out = Vec::new();
        if number == 1 {
            out.extend_from_slice(&SALT_BYTES);
        }
        out.extend_from_slice(&body);
        out.extend_from_slice(&iv);
        let mut mac = Hmac::<Sha512>::new_from_slice(&cipher.hmac_key(&SALT_BYTES)).unwrap();
        mac.update(&out[if number == 1 { SALT } else { 0 }..]);
        mac.update(&number.to_le_bytes());
        out.extend_from_slice(&mac.finalize().into_bytes());
        sealed.extend_from_slice(&out);
    }
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed));
    assert!(matches!(
        Cipher::open_passphrase(src.as_ref(), b"wrong", 4000, PS),
        Err(CipherError::WrongKey)
    ));
    // A page size the format cannot have is refused, never read.
    assert!(Cipher::open_passphrase(src.as_ref(), passphrase, 4000, 1000).is_err());
    let c = Cipher::open_passphrase(src.as_ref(), passphrase, 4000, PS).unwrap();
    let db = Database::open(c.source(src), None).unwrap();
    let rows = bodies(&db);
    assert_eq!(rows.len(), 60);
    assert_eq!(rows[59], "message number 60");
}

/// A page sealed with a plain header of 32 bytes and the salt kept in the key spec
/// (what GRDB's `cipher_plaintext_header_size = 32` gives, Signal and Session on iOS).
fn seal_page_plain_header(plain: &[u8], number: u32, iv_seed: u8) -> Vec<u8> {
    let cipher = Cipher::sqlcipher(KEY);
    let start = if number == 1 { 32 } else { 0 };
    let end = PAGE_SIZE - RESERVE;
    let iv = [iv_seed; IV];
    let mut body = plain[start..end].to_vec();
    let len = body.len();
    cbc::Encryptor::<aes::Aes256>::new_from_slices(&KEY, &iv)
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut body, len)
        .unwrap();
    let mut out = plain[..start].to_vec();
    out.extend_from_slice(&body);
    out.extend_from_slice(&iv);
    let mut mac = Hmac::<Sha512>::new_from_slice(&cipher.hmac_key(&SALT_BYTES)).unwrap();
    mac.update(&out[start..]);
    mac.update(&number.to_le_bytes());
    out.extend_from_slice(&mac.finalize().into_bytes());
    assert_eq!(out.len(), PAGE_SIZE);
    out
}

fn spec() -> Vec<u8> {
    [KEY.as_slice(), SALT_BYTES.as_slice()].concat()
}

#[test]
fn a_database_with_a_plain_header_opens_with_its_key_spec() {
    let dir = tempfile::tempdir().unwrap();
    let (con, path) = plain_database(dir.path(), false);
    drop(con);
    let plain = std::fs::read(&path).unwrap();
    let sealed: Vec<u8> = plain
        .chunks(PAGE_SIZE)
        .enumerate()
        .flat_map(|(i, p)| seal_page_plain_header(p, i as u32 + 1, i as u8 + 1))
        .collect();
    // The file starts like a SQLite file: the salt is not in it.
    assert!(sealed.starts_with(b"SQLite format 3\0"));
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed));

    let cipher = Cipher::open_keyspec(src.as_ref(), &spec(), 32).unwrap();
    let db = Database::open(cipher.source(src.clone()), None).unwrap();
    let rows = bodies(&db);
    assert_eq!(rows.len(), 200);
    assert_eq!(rows[199], "message number 200");

    // A wrong key, a wrong salt, a spec of the wrong length, a header size that is not
    // the one the file was sealed with: refused, never a panic.
    let mut wrong = spec();
    wrong[0] ^= 1;
    assert!(matches!(
        Cipher::open_keyspec(src.as_ref(), &wrong, 32),
        Err(CipherError::WrongKey)
    ));
    let mut wrong = spec();
    wrong[40] ^= 1;
    assert!(Cipher::open_keyspec(src.as_ref(), &wrong, 32).is_err());
    assert!(Cipher::open_keyspec(src.as_ref(), &KEY, 32).is_err());
    assert!(Cipher::open_keyspec(src.as_ref(), &spec(), 48).is_err());
    assert!(Cipher::open_keyspec(src.as_ref(), &spec(), 0).is_err());
}

/// SQLCipher 3 (Snapchat's Memories): 1 024-byte pages, a reserve of 48 bytes (the IV, a 20-byte HMAC-SHA-1,
/// zeros), the MAC key from PBKDF2-HMAC-SHA-1; opened with a raw key.
fn seal_page_v3(plain: &[u8], number: u32, ps: usize, iv_seed: u8) -> Vec<u8> {
    let cipher = Cipher {
        key: KEY,
        scheme: Scheme::SqlCipher3,
        page_size: ps,
        plain_header: 0,
        mac_key: None,
    };
    let start = if number == 1 { SALT } else { 0 };
    let end = ps - RESERVE3;
    let iv = [iv_seed; IV];
    let mut body = plain[start..end].to_vec();
    let len = body.len();
    cbc::Encryptor::<aes::Aes256>::new_from_slices(&KEY, &iv)
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut body, len)
        .unwrap();
    let mut out = Vec::new();
    if number == 1 {
        out.extend_from_slice(&SALT_BYTES);
    }
    out.extend_from_slice(&body);
    out.extend_from_slice(&iv);
    let hmac_key = cipher.hmac_key(&SALT_BYTES);
    let mut mac = Hmac::<Sha1>::new_from_slice(&hmac_key).unwrap();
    mac.update(&out[SALT_BYTES.len() * (number == 1) as usize..]);
    mac.update(&number.to_le_bytes());
    out.extend_from_slice(&mac.finalize().into_bytes());
    out.resize(ps, 0);
    out
}

#[test]
fn a_sqlcipher_3_database_opens_with_a_raw_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("g.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("PRAGMA page_size = 1024;").unwrap();
    let mut reserve: i32 = RESERVE3 as i32;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            con.handle(),
            c"main".as_ptr(),
            38,
            std::ptr::from_mut(&mut reserve).cast(),
        )
    };
    assert_eq!(rc, 0);
    con.execute_batch("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);")
        .unwrap();
    for i in 1..=120 {
        con.execute(
            "INSERT INTO messages (body) VALUES (?1)",
            [format!("memory number {i}")],
        )
        .unwrap();
    }
    drop(con);
    let plain = std::fs::read(&path).unwrap();
    let sealed: Vec<u8> = plain
        .chunks(1024)
        .enumerate()
        .flat_map(|(i, p)| seal_page_v3(p, i as u32 + 1, 1024, i as u8 + 1))
        .collect();
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed));
    let cipher = Cipher::open_v3(src.as_ref(), &KEY, 1024).unwrap();
    let db = Database::open(cipher.source(src.clone()), None).unwrap();
    let rows = bodies(&db);
    assert_eq!(rows.len(), 120);
    assert_eq!(rows[119], "memory number 120");
    // A wrong key, and the other version's layout, are refused.
    assert_eq!(
        Cipher::open_v3(src.as_ref(), &[9; 32], 1024).err(),
        Some(CipherError::WrongKey)
    );
    assert!(Cipher::open_sized(src.as_ref(), KEY, 1024).is_err());
}
