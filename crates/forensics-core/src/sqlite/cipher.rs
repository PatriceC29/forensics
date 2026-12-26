//! SQLCipher 4 databases opened with a raw key (Signal Desktop's `db.sqlite`:
//! `PRAGMA key = "x'<64 hex digits>'"`, 4 096-byte pages, HMAC-SHA-512), read
//! page by page, never by the C library: a [`DataSource`] that shows the
//! database as plain SQLite, which [`Database`](super::Database) then reads
//! like any other file. Nothing is written; no page is decrypted until it is
//! asked for.
//!
//! A page is `ciphertext | IV (16) | HMAC (64)` (the last 80 bytes reserved);
//! the first 16 bytes of page 1 are the salt, left in the clear (they take the
//! place of the `SQLite format 3\0` magic). AES-256-CBC with the key itself;
//! the HMAC key is PBKDF2-HMAC-SHA-512 of the key with the salt xor `0x3a`,
//! two rounds. The **write-ahead log** keeps its 32-byte and 24-byte headers
//! in the clear and encrypts only the page of each frame (the same way, the
//! page number being the frame's); its checksums cover the encrypted bytes, so
//! [`Cipher::wal`] re-seals them over the decrypted ones for the plain reader.
//!
//! Format: https://www.zetetic.net/sqlcipher/design/ (described, not copied).
//!
//! WhatsApp Desktop's own stores (the WebView2 build: `session.db`,
//! `nativeSettings.db`, …) share the shape -- 4 096-byte pages, a log that
//! encrypts only its frames' pages -- with another cipher
//! ([`Cipher::open_ofb`]): AES-256 in OFB mode over the whole page, the IV
//! being the page number (little endian, 4 bytes) and the page's last 12
//! bytes (its reserved space, in the clear, which is all there is of an
//! authentication), and bytes 16..24 of page 1 (page size, versions, reserved
//! space) left in the clear. No MAC: a key is right when page 1 reads as
//! SQLite.

use std::sync::Arc;

use aes::cipher::{
    block_padding::NoPadding, BlockCipherEncrypt, BlockModeDecrypt, KeyInit, KeyIvInit,
};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha512;

use super::wal_checksum;
use crate::datasource::{DataSource, SourceMetadata};

const SALT: usize = 16;
const IV: usize = 16;
const HMAC_LEN: usize = 64;
const RESERVE: usize = IV + HMAC_LEN;
/// SQLCipher 3's reserve (the IV, a 20-byte HMAC-SHA-1, padded to a multiple of 16) and its MAC.
const RESERVE3: usize = 48;
const HMAC3_LEN: usize = 20;
/// SQLCipher 4's default, and Signal's.
const PAGE_SIZE: usize = 4096;
/// A log bigger than this is not read whole (the database then has none).
const MAX_WAL: u64 = 512 << 20;

/// Why a file did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherError {
    /// Too short, or not a page of this layout.
    NotSqlCipher,
    /// The key does not authenticate page 1.
    WrongKey,
}

/// The page layout and cipher a key goes with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    SqlCipher4,
    /// SQLCipher 3 (`cipher_compatibility = 3`): HMAC-SHA-1 in a reserve of 48 bytes (the IV, the
    /// 20-byte MAC, zeros), the MAC key PBKDF2-HMAC-SHA-1 -- Snapchat's Memories.
    SqlCipher3,
    /// WhatsApp Desktop: AES-256-OFB, see the module's header.
    Ofb,
}

/// A key and the page layout it opens.
pub struct Cipher {
    key: [u8; 32],
    scheme: Scheme,
    /// 4 096 (SQLCipher 4's default, Signal's), or what the application sets
    /// (Zoom: 1 024).
    page_size: usize,
    /// Bytes at the start of page 1 left in the clear (`cipher_plaintext_header_size`:
    /// 32 for the iOS apps built on GRDB, Signal and Session), the salt then being
    /// kept apart, in the key spec; 0 for the ordinary layout (the salt is the
    /// first 16 bytes).
    plain_header: usize,
    /// The key of the pages' HMAC (from the key and the salt), once the
    /// database is opened: every page read is checked with it, not only the
    /// first. `None`: not checked (the OFB layout has no MAC; a test cipher).
    mac_key: Option<[u8; 32]>,
}

/// The reserved bytes at the end of a page of the OFB layout (the IV's tail).
const OFB_RESERVE: usize = 12;

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

impl Cipher {
    /// For the tests: a cipher with no database to check.
    #[cfg(test)]
    pub(crate) fn sqlcipher(key: [u8; 32]) -> Cipher {
        Cipher {
            key,
            scheme: Scheme::SqlCipher4,
            page_size: PAGE_SIZE,
            plain_header: 0,
            mac_key: None,
        }
    }

    /// `key` opens the database in `src` when it authenticates page 1.
    pub fn open(src: &dyn DataSource, key: &[u8]) -> Result<Cipher, CipherError> {
        let key: [u8; 32] = key.try_into().map_err(|_| CipherError::WrongKey)?;
        Self::open_sized(src, key, PAGE_SIZE)
    }

    /// A database opened with a **passphrase** (`PRAGMA key = 'text'`): the key
    /// is PBKDF2-HMAC-SHA-512 of it with the file's salt (the first 16 bytes),
    /// `rounds` rounds -- Zoom's: 4 000 rounds, 1 024-byte pages.
    pub fn open_passphrase(
        src: &dyn DataSource,
        passphrase: &[u8],
        rounds: u32,
        page_size: usize,
    ) -> Result<Cipher, CipherError> {
        let salt = src
            .read_range(0..SALT as u64)
            .map_err(|_| CipherError::NotSqlCipher)?;
        if salt.len() < SALT {
            return Err(CipherError::NotSqlCipher);
        }
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha512>(passphrase, &salt, rounds, &mut key);
        Self::open_sized(src, key, page_size)
    }

    fn open_sized(
        src: &dyn DataSource,
        key: [u8; 32],
        page_size: usize,
    ) -> Result<Cipher, CipherError> {
        // A page holds at least the salt, the reserve and some data.
        if page_size < 512 || !page_size.is_power_of_two() || page_size > 65_536 {
            return Err(CipherError::NotSqlCipher);
        }
        let page = src
            .read_range(0..page_size as u64)
            .map_err(|_| CipherError::NotSqlCipher)?;
        if page.len() < page_size || page.starts_with(b"SQLite format 3\0") {
            return Err(CipherError::NotSqlCipher);
        }
        let cipher = Cipher {
            key,
            scheme: Scheme::SqlCipher4,
            page_size,
            plain_header: 0,
            mac_key: None,
        };
        let hmac_key = cipher.hmac_key(&page[..SALT]);
        let mut mac = Hmac::<Sha512>::new_from_slice(&hmac_key).expect("any key length");
        mac.update(&page[SALT..page_size - HMAC_LEN]);
        mac.update(&1u32.to_le_bytes());
        mac.verify_slice(&page[page_size - HMAC_LEN..])
            .map_err(|_| CipherError::WrongKey)?;
        Ok(Cipher {
            mac_key: Some(hmac_key),
            ..cipher
        })
    }

    /// A database opened with a **key spec** (`PRAGMA key = "x'<key><salt>'"`, 96 hex
    /// digits: the 32-byte key and the 16-byte salt) and a **plain header** of
    /// `plain_header` bytes (`cipher_plaintext_header_size`): Signal and Session
    /// on iOS (GRDB; the spec is the keychain's `GRDBDatabaseCipherKeySpec`, 32 bytes
    /// of header). The file starts with `SQLite format 3\0` -- the salt is not in it --
    /// and page 1 encrypts only what follows the header. Page 1's HMAC (over the
    /// encrypted part, its IV and the page number) tells a right spec from a wrong one.
    pub fn open_keyspec(
        src: &dyn DataSource,
        spec: &[u8],
        plain_header: usize,
    ) -> Result<Cipher, CipherError> {
        if spec.len() != 48 || plain_header < SALT || !plain_header.is_multiple_of(16) {
            return Err(CipherError::WrongKey);
        }
        let key: [u8; 32] = spec[..32].try_into().map_err(|_| CipherError::WrongKey)?;
        let page = src
            .read_range(0..PAGE_SIZE as u64)
            .map_err(|_| CipherError::NotSqlCipher)?;
        if page.len() < PAGE_SIZE || !page.starts_with(b"SQLite format 3\0") {
            return Err(CipherError::NotSqlCipher);
        }
        let cipher = Cipher {
            key,
            scheme: Scheme::SqlCipher4,
            page_size: PAGE_SIZE,
            plain_header,
            mac_key: None,
        };
        let hmac_key = cipher.hmac_key(&spec[32..]);
        let mut mac = Hmac::<Sha512>::new_from_slice(&hmac_key).expect("any key length");
        mac.update(&page[plain_header..PAGE_SIZE - HMAC_LEN]);
        mac.update(&1u32.to_le_bytes());
        mac.verify_slice(&page[PAGE_SIZE - HMAC_LEN..])
            .map_err(|_| CipherError::WrongKey)?;
        Ok(Cipher {
            mac_key: Some(hmac_key),
            ..cipher
        })
    }

    /// A SQLCipher 3 database opened with a **passphrase** (`PRAGMA key = 'text'`): the key is
    /// PBKDF2-HMAC-**SHA-1** of it with the file's salt, `rounds` rounds (64 000 by default),
    /// `page_size`-byte pages (1 024 by default) -- Wickr Me's of 2020.
    pub fn open_passphrase_v3(
        src: &dyn DataSource,
        passphrase: &[u8],
        rounds: u32,
        page_size: usize,
    ) -> Result<Cipher, CipherError> {
        let salt = src
            .read_range(0..SALT as u64)
            .map_err(|_| CipherError::NotSqlCipher)?;
        if salt.len() < SALT {
            return Err(CipherError::NotSqlCipher);
        }
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha1>(passphrase, &salt, rounds, &mut key);
        Self::open_v3(src, &key, page_size)
    }

    /// `key` (raw, 32 bytes: `PRAGMA key = "x'<key>'"`) opens the SQLCipher 3 database in `src`
    /// (`page_size`-byte pages) when it authenticates page 1.
    pub fn open_v3(
        src: &dyn DataSource,
        key: &[u8],
        page_size: usize,
    ) -> Result<Cipher, CipherError> {
        let key: [u8; 32] = key.try_into().map_err(|_| CipherError::WrongKey)?;
        if page_size < 512 || !page_size.is_power_of_two() || page_size > 65_536 {
            return Err(CipherError::NotSqlCipher);
        }
        let page = src
            .read_range(0..page_size as u64)
            .map_err(|_| CipherError::NotSqlCipher)?;
        if page.len() < page_size || page.starts_with(b"SQLite format 3\0") {
            return Err(CipherError::NotSqlCipher);
        }
        let cipher = Cipher {
            key,
            scheme: Scheme::SqlCipher3,
            page_size,
            plain_header: 0,
            mac_key: None,
        };
        let hmac_key = cipher.hmac_key(&page[..SALT]);
        let mut mac = Hmac::<Sha1>::new_from_slice(&hmac_key).expect("any key length");
        mac.update(&page[SALT..page_size - RESERVE3 + IV]);
        mac.update(&1u32.to_le_bytes());
        mac.verify_slice(&page[page_size - RESERVE3 + IV..page_size - RESERVE3 + IV + HMAC3_LEN])
            .map_err(|_| CipherError::WrongKey)?;
        Ok(Cipher {
            mac_key: Some(hmac_key),
            ..cipher
        })
    }

    /// `key` opens the OFB-layout database in `src` when its page 1 reads as
    /// SQLite once decrypted.
    pub fn open_ofb(src: &dyn DataSource, key: &[u8]) -> Result<Cipher, CipherError> {
        let key: [u8; 32] = key.try_into().map_err(|_| CipherError::WrongKey)?;
        let page = src
            .read_range(0..PAGE_SIZE as u64)
            .map_err(|_| CipherError::NotSqlCipher)?;
        if page.len() < PAGE_SIZE || page.starts_with(b"SQLite format 3\0") {
            return Err(CipherError::NotSqlCipher);
        }
        let cipher = Cipher {
            key,
            scheme: Scheme::Ofb,
            page_size: PAGE_SIZE,
            plain_header: 0,
            mac_key: None,
        };
        cipher
            .page(1, &page)
            .starts_with(b"SQLite format 3\0")
            .then_some(cipher)
            .ok_or(CipherError::WrongKey)
    }

    /// The plain page `number` of the OFB layout.
    fn ofb_page(&self, number: u32, raw: &[u8]) -> Vec<u8> {
        let tail = PAGE_SIZE - OFB_RESERVE;
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&number.to_le_bytes());
        iv[4..].copy_from_slice(&raw[tail..PAGE_SIZE]);
        let aes = aes::Aes256::new(&self.key.into());
        let mut out = raw[..PAGE_SIZE].to_vec();
        let mut block = aes::cipher::Block::<aes::Aes256>::from(iv);
        for chunk in out.chunks_mut(16) {
            aes.encrypt_block(&mut block);
            for (b, k) in chunk.iter_mut().zip(block.iter()) {
                *b ^= k;
            }
        }
        if number == 1 {
            out[16..24].copy_from_slice(&raw[16..24]);
        }
        out[tail..].fill(0);
        out
    }

    /// For the tests of the OFB layout: a cipher with no database to check.
    #[cfg(test)]
    pub(crate) fn open_ofb_unchecked(key: [u8; 32]) -> Cipher {
        Cipher {
            key,
            scheme: Scheme::Ofb,
            page_size: PAGE_SIZE,
            plain_header: 0,
            mac_key: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn ofb_page_for_tests(&self, number: u32, raw: &[u8]) -> Vec<u8> {
        self.ofb_page(number, raw)
    }

    /// For other modules' tests: a database SQLite wrote with 4 096-byte pages (`sql` run in it), sealed as
    /// SQLCipher 4 seals it with `passphrase` and `rounds`.
    #[cfg(test)]
    pub(crate) fn sealed_v4_for_tests(sql: &str, passphrase: &[u8], rounds: u32) -> Vec<u8> {
        Self::sealed_for_tests(sql, passphrase, rounds, Scheme::SqlCipher4)
    }

    /// [`Self::sealed_v4_for_tests`], as SQLCipher 3 does it.
    #[cfg(test)]
    pub(crate) fn sealed_v3_for_tests(sql: &str, passphrase: &[u8], rounds: u32) -> Vec<u8> {
        Self::sealed_for_tests(sql, passphrase, rounds, Scheme::SqlCipher3)
    }

    #[cfg(test)]
    fn sealed_for_tests(sql: &str, passphrase: &[u8], rounds: u32, scheme: Scheme) -> Vec<u8> {
        use aes::cipher::BlockModeEncrypt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch("PRAGMA page_size = 4096;").unwrap();
        let v3 = scheme == Scheme::SqlCipher3;
        let reserved = if v3 { RESERVE3 } else { RESERVE };
        let mut reserve = reserved as i32;
        // SQLITE_FCNTL_RESERVE_BYTES, before the first write.
        let rc = unsafe {
            rusqlite::ffi::sqlite3_file_control(
                con.handle(),
                c"main".as_ptr(),
                38,
                std::ptr::from_mut(&mut reserve).cast(),
            )
        };
        assert_eq!(rc, 0);
        con.execute_batch(sql).unwrap();
        drop(con);
        let plain = std::fs::read(&path).unwrap();
        let salt = *b"fedcba9876543210";
        let mut key = [0u8; 32];
        if v3 {
            pbkdf2::pbkdf2_hmac::<Sha1>(passphrase, &salt, rounds, &mut key);
        } else {
            pbkdf2::pbkdf2_hmac::<Sha512>(passphrase, &salt, rounds, &mut key);
        }
        let cipher = Cipher {
            key,
            scheme,
            page_size: PAGE_SIZE,
            plain_header: 0,
            mac_key: None,
        };
        let hmac_key = cipher.hmac_key(&salt);
        let mut out = Vec::new();
        for (i, page) in plain.chunks(PAGE_SIZE).enumerate() {
            let number = i as u32 + 1;
            let start = if number == 1 { SALT } else { 0 };
            let iv = [number as u8; IV];
            let mut body = page[start..PAGE_SIZE - reserved].to_vec();
            let len = body.len();
            cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
                .unwrap()
                .encrypt_padded::<NoPadding>(&mut body, len)
                .unwrap();
            let mut sealed = Vec::new();
            if number == 1 {
                sealed.extend_from_slice(&salt);
            }
            sealed.extend_from_slice(&body);
            sealed.extend_from_slice(&iv);
            let signed = [&sealed[start..], &number.to_le_bytes()].concat();
            if v3 {
                let mut mac = Hmac::<Sha1>::new_from_slice(&hmac_key).unwrap();
                mac.update(&signed);
                sealed.extend_from_slice(&mac.finalize().into_bytes());
            } else {
                let mut mac = Hmac::<Sha512>::new_from_slice(&hmac_key).unwrap();
                mac.update(&signed);
                sealed.extend_from_slice(&mac.finalize().into_bytes());
            }
            sealed.resize(PAGE_SIZE, 0);
            out.extend(sealed);
        }
        out
    }

    fn hmac_key(&self, salt: &[u8]) -> [u8; 32] {
        let salt: Vec<u8> = salt.iter().map(|b| b ^ 0x3a).collect();
        let mut out = [0u8; 32];
        if self.scheme == Scheme::SqlCipher3 {
            pbkdf2::pbkdf2_hmac::<Sha1>(&self.key, &salt, 2, &mut out);
        } else {
            pbkdf2::pbkdf2_hmac::<Sha512>(&self.key, &salt, 2, &mut out);
        }
        out
    }

    /// Whether page `number`'s HMAC (over its encrypted bytes, its IV and its
    /// number) is right: a page altered, or of another database, is not
    /// given as this one's. True when there is no MAC to check.
    fn authentic(&self, number: u32, raw: &[u8]) -> bool {
        let Some(mac_key) = self.mac_key else {
            return true;
        };
        let ps = self.page_size;
        let start = match (number, self.plain_header) {
            (1, 0) => SALT,
            (1, header) => header,
            _ => 0,
        };
        if raw.len() < ps {
            return false;
        }
        if self.scheme == Scheme::SqlCipher3 {
            let tag = ps - RESERVE3 + IV;
            let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&mac_key) else {
                return false;
            };
            mac.update(&raw[start..tag]);
            mac.update(&number.to_le_bytes());
            mac.verify_slice(&raw[tag..tag + HMAC3_LEN]).is_ok()
        } else {
            let Ok(mut mac) = Hmac::<Sha512>::new_from_slice(&mac_key) else {
                return false;
            };
            mac.update(&raw[start..ps - HMAC_LEN]);
            mac.update(&number.to_le_bytes());
            mac.verify_slice(&raw[ps - HMAC_LEN..]).is_ok()
        }
    }

    /// The plain page `number` (1-based) from its `PAGE_SIZE` encrypted bytes.
    /// Page 1 gets the SQLite magic back where the salt was; the reserved
    /// bytes are zeroed.
    fn page(&self, number: u32, raw: &[u8]) -> Vec<u8> {
        if self.scheme == Scheme::Ofb {
            return self.ofb_page(number, raw);
        }
        let ps = self.page_size;
        let start = match (number, self.plain_header) {
            (1, 0) => SALT,
            (1, header) => header,
            _ => 0,
        };
        let end = ps
            - if self.scheme == Scheme::SqlCipher3 {
                RESERVE3
            } else {
                RESERVE
            };
        let mut body = raw[start..end].to_vec();
        if let Ok(d) =
            cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.key, &raw[end..end + IV])
        {
            let _ = d.decrypt_padded::<NoPadding>(&mut body);
        }
        let mut out = Vec::with_capacity(ps);
        if number == 1 && self.plain_header > 0 {
            // The header was never encrypted: it is the file's own.
            out.extend_from_slice(&raw[..self.plain_header]);
        } else if number == 1 {
            out.extend_from_slice(b"SQLite format 3\0");
        }
        out.extend_from_slice(&body);
        out.resize(ps, 0);
        out
    }

    /// The database in `src` as plain SQLite.
    pub fn source(self, src: Arc<dyn DataSource>) -> Arc<dyn DataSource> {
        let mut meta = src.metadata().clone();
        meta.readonly_verified = true;
        Arc::new(Decrypted {
            cipher: self,
            src,
            meta,
        })
    }

    /// The write-ahead log `raw` with its pages decrypted and its checksums
    /// re-sealed: the frames the log's own chain accepts, no further (a frame
    /// of an earlier generation or after a torn write is not made valid).
    /// `None` when it is not a log of this page size.
    pub fn wal(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let magic = be32(raw, 0)?;
        if raw.len() < 32
            || (magic != 0x377f_0682 && magic != 0x377f_0683)
            || be32(raw, 8)? as usize != self.page_size
        {
            return None;
        }
        let big = magic == 0x377f_0683;
        let (mut old, mut new) = ((0u32, 0u32), (0u32, 0u32));
        old = wal_checksum(&raw[..24], old.0, old.1, big);
        if old != (be32(raw, 24)?, be32(raw, 28)?) {
            return None;
        }
        new = wal_checksum(&raw[..24], new.0, new.1, big);
        let mut out = raw[..32].to_vec();
        let frame = 24 + self.page_size;
        for chunk in raw[32..].chunks_exact(frame) {
            let (head, page) = chunk.split_at(24);
            let number = be32(head, 0)?;
            // The chain, as the log wrote it: a break ends the log.
            old = wal_checksum(&head[..8], old.0, old.1, big);
            old = wal_checksum(page, old.0, old.1, big);
            if number == 0
                || head[8..16] != raw[16..24]
                || old != (be32(head, 16)?, be32(head, 20)?)
            {
                break;
            }
            // A frame whose page does not authenticate ends the log too.
            if !self.authentic(number, page) {
                break;
            }
            let plain = self.page(number, page);
            new = wal_checksum(&head[..8], new.0, new.1, big);
            new = wal_checksum(&plain, new.0, new.1, big);
            out.extend_from_slice(&head[..16]);
            out.extend_from_slice(&new.0.to_be_bytes());
            out.extend_from_slice(&new.1.to_be_bytes());
            out.extend_from_slice(&plain);
        }
        Some(out)
    }

    /// [`wal`](Self::wal) of a log kept in `src`. One too large or unreadable
    /// is said ([`crate::job::left_out`]): what it holds is the newest of all.
    pub fn wal_source(&self, src: &dyn DataSource) -> Option<Vec<u8>> {
        let raw = if src.len() > MAX_WAL {
            Err(format!("larger than {} MiB", MAX_WAL >> 20))
        } else {
            src.read_range(0..src.len()).map_err(|e| e.to_string())
        };
        match raw {
            Ok(raw) => self.wal(&raw),
            Err(why) => {
                crate::job::left_out(format!(
                    "the write-ahead log ({} bytes) was not applied: {why}",
                    src.len()
                ));
                None
            }
        }
    }
}

struct Decrypted {
    cipher: Cipher,
    src: Arc<dyn DataSource>,
    meta: SourceMetadata,
}

impl DataSource for Decrypted {
    fn len(&self) -> u64 {
        self.src.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = self.src.len();
        if offset >= len || buf.is_empty() {
            return Ok(0);
        }
        let end = (offset + buf.len() as u64).min(len);
        let ps = self.cipher.page_size as u64;
        let mut at = offset;
        while at < end {
            let index = at / ps;
            let page_start = index * ps;
            let raw = self.src.read_range(page_start..page_start + ps)?;
            // A last page cut short is passed on as it is.
            let plain = if raw.len() as u64 == ps {
                let number = index as u32 + 1;
                if !self.cipher.authentic(number, &raw) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("page {number}: its HMAC does not match (altered)"),
                    ));
                }
                self.cipher.page(number, &raw)
            } else {
                raw
            };
            let from = (at - page_start) as usize;
            let to = ((end - page_start) as usize).min(plain.len());
            let n = to.saturating_sub(from);
            if n == 0 {
                break;
            }
            buf[(at - offset) as usize..][..n].copy_from_slice(&plain[from..from + n]);
            at += n as u64;
        }
        Ok((at - offset) as usize)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.meta
    }
}

#[cfg(test)]
mod tests;
