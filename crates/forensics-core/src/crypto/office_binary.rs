//! Word 97-2003 and Excel 97-2003 documents saved with a password: their
//! streams RC4-encrypted ([MS-OFFCRYPTO] 2.3.6 "Office Binary Document RC4
//! Encryption" and 2.3.5 "RC4 CryptoAPI"), opened with the case's passwords
//! (the empty one, the trousseau, what was typed this session -- never
//! guessed) and Excel's documented default, `VelvetSweatshop`.
//!
//! - **The header** (Word: the table stream's first `lKey` bytes; Excel: the
//!   `FILEPASS` record): a version, then for RC4 (1.1) a salt, an encrypted
//!   verifier and its MD5; for RC4 CryptoAPI (2.2, 3.2, 4.2) flags, an
//!   `EncryptionHeader` (the key size at 16, 40 bits when 0) and an
//!   `EncryptionVerifier` (salt, verifier, its SHA-1).
//! - **The keys**: RC4 -- MD5 of the UTF-16 password, its first 5 bytes and
//!   the salt repeated 16 times hashed again, then the block number;
//!   CryptoAPI -- SHA-1 of the salt and the password, then of that and the
//!   block number (a 40-bit key padded with zeros to 128 bits).
//! - **The data**: a fresh RC4 for every block (512 bytes in Word, 1024 in
//!   Excel), the block counted from the stream's start.
//! - **Word**: `WordDocument` (its first 0x44 bytes kept as stored, the
//!   encryption flags cleared), the table stream and `Data` decrypted whole.
//!   **Excel**: the `Workbook` stream's record bodies, by their offset in
//!   the stream; the headers and the records that must stay plain (`BOF`,
//!   `FILEPASS`, `UsrExcl`, `FileLock`, `InterfaceHdr`, `RRDInfo`, `RRDHead`,
//!   `BoundSheet8`'s first 4 bytes) kept, `FILEPASS` blanked.
//!
//! Format: [MS-OFFCRYPTO], [MS-DOC], [MS-XLS], msoffcrypto-tool (MIT;
//! described, not copied). Checked byte for byte against msoffcrypto-tool's
//! decrypted samples. Not handled: the XOR obfuscation of old Excel and Word
//! files, PowerPoint's encryption (per record, through its persist directory).

use md5::Md5;
use sha1::{Digest, Sha1};

use super::rc4::Rc4;

/// Excel's password for a workbook protected without one to open it.
const EXCEL_DEFAULT: &str = "VelvetSweatshop";

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// How a document is encrypted, and the password that opened it.
#[derive(Clone)]
pub struct Key {
    rc4: bool,
    salt: Vec<u8>,
    /// CryptoAPI's key size in bits.
    bits: usize,
    password: Vec<u8>,
}

impl Key {
    /// The RC4 key of block `block`.
    fn block(&self, block: u32) -> Vec<u8> {
        if self.rc4 {
            let h0 = Md5::digest(&self.password);
            let mut buf = Vec::with_capacity(16 * 21);
            for _ in 0..16 {
                buf.extend_from_slice(&h0[..5]);
                buf.extend_from_slice(&self.salt);
            }
            let h1 = Md5::digest(&buf);
            let mut last = h1[..5].to_vec();
            last.extend_from_slice(&block.to_le_bytes());
            Md5::digest(&last).to_vec()
        } else {
            let h0 = Sha1::new()
                .chain_update(&self.salt)
                .chain_update(&self.password)
                .finalize();
            let h = Sha1::new()
                .chain_update(h0)
                .chain_update(block.to_le_bytes())
                .finalize();
            if self.bits == 40 {
                let mut k = h[..5].to_vec();
                k.resize(16, 0);
                k
            } else {
                h[..self.bits / 8].to_vec()
            }
        }
    }

    /// Decrypts `data`, which starts at `offset` in its stream, in blocks of
    /// `block_size` counted from the stream's start.
    pub fn decrypt(&self, offset: u64, data: &mut [u8], block_size: u64) {
        let mut done = 0usize;
        while done < data.len() {
            let at = offset + done as u64;
            let block = at / block_size;
            let mut rc4 = Rc4::new(&self.block(block as u32));
            // The key stream from the block's start up to `at`, unused.
            let mut skip = vec![0u8; (at % block_size) as usize];
            rc4.apply(&mut skip);
            let n = ((block_size - at % block_size) as usize).min(data.len() - done);
            rc4.apply(&mut data[done..done + n]);
            done += n;
        }
    }
}

/// The key `header` (starting with its version) and one of the case's
/// passwords open, when one does.
pub fn open(header: &[u8], excel: bool) -> Option<Key> {
    let (major, minor) = (le16(header, 0)?, le16(header, 2)?);
    let (mut key, verifier, hash) = match (major, minor) {
        (1, 1) => (
            Key {
                rc4: true,
                salt: header.get(4..20)?.to_vec(),
                bits: 128,
                password: Vec::new(),
            },
            header.get(20..36)?,
            header.get(36..52)?,
        ),
        (2..=4, 2) => {
            let header_size = le32(header, 8)? as usize;
            let eh = header.get(12..12usize.checked_add(header_size)?)?;
            let bits = match le32(eh, 16)? {
                0 => 40,
                b @ (40 | 56 | 64 | 128) => b as usize,
                _ => return None,
            };
            let v = header.get(12 + header_size..)?;
            if le32(v, 0)? != 16 {
                return None;
            }
            (
                Key {
                    rc4: false,
                    salt: v.get(4..20)?.to_vec(),
                    bits,
                    password: Vec::new(),
                },
                v.get(20..36)?,
                v.get(40..60)?,
            )
        }
        _ => return None,
    };
    let mut passwords = super::document_passwords::candidates();
    if excel {
        passwords.push(EXCEL_DEFAULT.to_string());
    }
    passwords.into_iter().find_map(|p| {
        key.password = p.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut rc4 = Rc4::new(&key.block(0));
        let mut v = verifier.to_vec();
        let mut h = hash.to_vec();
        rc4.apply(&mut v);
        rc4.apply(&mut h);
        let ok = if key.rc4 {
            Md5::digest(&v)[..] == h[..]
        } else {
            Sha1::digest(&v)[..] == h[..20]
        };
        ok.then(|| key.clone())
    })
}

/// `WordDocument`, the table stream and `Data`, decrypted.
pub type WordStreams = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

/// The Word streams decrypted: `WordDocument` (its first 0x44 bytes as
/// stored, the encryption flags cleared), the table stream, `Data` -- or
/// `None` when the document isn't RC4-encrypted or no password opens it.
pub fn word(word_document: &[u8], table: &[u8], data: Option<&[u8]>) -> Option<WordStreams> {
    let flags = le16(word_document, 0x0A)?;
    // fEncrypted, not fObfuscated (XOR).
    if flags & 0x0100 == 0 || flags & 0x8000 != 0 {
        return None;
    }
    let header_len = le32(word_document, 0x0E)? as usize;
    let key = open(table.get(..header_len)?, false)?;
    let mut wd = word_document.to_vec();
    key.decrypt(0, &mut wd, 512);
    let kept = 0x44.min(wd.len());
    wd[..kept].copy_from_slice(&word_document[..kept]);
    let cleared = flags & !0x0100 & !0x8000;
    wd[0x0A..0x0C].copy_from_slice(&cleared.to_le_bytes());
    wd[0x0E..0x12].copy_from_slice(&0u32.to_le_bytes());
    let mut t = table.to_vec();
    key.decrypt(0, &mut t, 512);
    let d = data.map(|d| {
        let mut d = d.to_vec();
        key.decrypt(0, &mut d, 512);
        d
    });
    Some((wd, t, d))
}

/// The `Workbook` stream decrypted, or `None` when it has no RC4 `FILEPASS`
/// or no password opens it.
pub fn workbook(stream: &[u8]) -> Option<Vec<u8>> {
    // The records: (offset of the header, type, body length).
    let mut records = Vec::new();
    let mut at = 0usize;
    while let (Some(kind), Some(len)) = (le16(stream, at), le16(stream, at + 2)) {
        let len = len as usize;
        if at + 4 + len > stream.len() {
            break;
        }
        records.push((at, kind, len));
        at += 4 + len;
    }
    let &(fp_at, _, fp_len) = records.iter().find(|r| r.1 == 0x002F)?;
    let fp = &stream[fp_at + 4..fp_at + 4 + fp_len];
    // wEncryptionType 1: RC4 (0 is the XOR obfuscation).
    if le16(fp, 0)? != 1 {
        return None;
    }
    let key = open(&fp[2..], true)?;
    let mut out = stream.to_vec();
    for &(at, kind, len) in &records {
        let body = at + 4..at + 4 + len;
        match kind {
            // BOF, UsrExcl, FileLock, InterfaceHdr, RRDInfo, RRDHead: plain.
            0x0809 | 0x0194 | 0x0195 | 0x00E1 | 0x0196 | 0x0138 => {}
            // FILEPASS: gone, a record of nothing in its place.
            0x002F => {
                out[at..at + 2].copy_from_slice(&0u16.to_le_bytes());
                out[body].fill(0);
            }
            // BoundSheet8: its stream position (4 bytes) stays plain.
            0x0085 => {
                let from = (at + 8).min(at + 4 + len);
                key.decrypt(from as u64, &mut out[from..at + 4 + len], 1024);
            }
            _ => key.decrypt(body.start as u64, &mut out[body], 1024),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::filesystem::ole::Cfb;

    fn cfb(name: &str) -> Cfb {
        let path = format!(
            "{}/testdata/office/encrypted/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(path).unwrap();
        Cfb::open(Arc::new(crate::viewer::testing::MemorySource::new(bytes))).unwrap()
    }

    /// msoffcrypto-tool's samples (RC4 CryptoAPI, `Password1234_`): the
    /// streams decrypted are its own decrypted file's, byte for byte.
    #[test]
    fn word_and_excel_streams_decrypt_as_msoffcrypto_tools_do() {
        let _guard = super::super::document_passwords::test_guard();
        let (enc, plain) = (
            cfb("rc4cryptoapi_password.doc"),
            cfb("rc4cryptoapi_password_plain.doc"),
        );
        let table = if le16(&enc.read("/WordDocument").unwrap(), 0x0A).unwrap() & 0x0200 != 0 {
            "/1Table"
        } else {
            "/0Table"
        };
        let args = (
            enc.read("/WordDocument").unwrap(),
            enc.read(table).unwrap(),
            enc.read("/Data"),
        );
        super::super::document_passwords::set(vec!["autre".into()]);
        assert!(word(&args.0, &args.1, args.2.as_deref()).is_none());
        super::super::document_passwords::set(vec!["Password1234_".into()]);
        let (wd, t, d) = word(&args.0, &args.1, args.2.as_deref()).unwrap();
        assert_eq!(wd, plain.read("/WordDocument").unwrap());
        // The table's first bytes held the encryption header: what
        // msoffcrypto-tool writes there is its own, the rest must match.
        let pt = plain.read(table).unwrap();
        let header = le32(&args.0, 0x0E).unwrap() as usize;
        assert_eq!(t[header..], pt[header..]);
        assert_eq!(d, plain.read("/Data"));

        let (enc, plain) = (
            cfb("rc4cryptoapi_password.xls"),
            cfb("rc4cryptoapi_password_plain.xls"),
        );
        let wb = workbook(&enc.read("/Workbook").unwrap()).unwrap();
        assert_eq!(wb, plain.read("/Workbook").unwrap());
        super::super::document_passwords::set(Vec::new());
    }

    #[test]
    fn damaged_streams_never_panic() {
        let _guard = super::super::document_passwords::test_guard();
        super::super::document_passwords::set(vec!["Password1234_".into()]);
        let wb = cfb("rc4cryptoapi_password.xls").read("/Workbook").unwrap();
        let doc = cfb("rc4cryptoapi_password.doc");
        let (wd, t) = (
            doc.read("/WordDocument").unwrap(),
            doc.read("/1Table").or_else(|| doc.read("/0Table")).unwrap(),
        );
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..500 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let mut m = wb.clone();
            let at = rng as usize % m.len().min(4096);
            m[at] ^= (rng >> 32) as u8 | 1;
            let _ = workbook(&m[..m.len() - (rng >> 40) as usize % 64]);
            let mut h = t.clone();
            let at = rng as usize % h.len().min(512);
            h[at] ^= (rng >> 32) as u8 | 1;
            let _ = word(&wd, &h, None);
        }
        super::super::document_passwords::set(Vec::new());
    }
}
