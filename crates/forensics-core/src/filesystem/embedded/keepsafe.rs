//! A KeepSafe picture on an iPhone (`artifacts::ios_keepsafe`, `Documents/primary/<xx>/<id>:100`, its
//! preview `…:100.preview`, its thumbnail `…:100.thumb`): the original file encrypted with the vault's
//! key (`skey.data`, 16 bytes, AES-128), **`pad (1) | IV (16) | AES-128-CBC` from the file's start**, the
//! plain file followed by `pad` bytes of zero padding (its own, removed). Read once the case holds the key
//! (`case::messenger::publish_attachment_keys`), as a container of one element, at random (CBC needs only
//! the block before the one wanted).

use std::sync::Arc;

use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};

use super::super::archive::{Content, Item};
use super::{element, field};
use crate::crypto::attachment_keys;
use crate::datasource::{DataSource, SourceMetadata};

/// The vault key's length: AES-128.
pub const KEY_LEN: usize = 16;
const BLOCK: usize = 16;
/// The pad byte, then the IV, before the ciphertext.
const PREFIX: u64 = 1 + BLOCK as u64;

/// The plain size of the KeepSafe file `source` (`None` when its shape does not fit).
fn plain_size(source: &dyn DataSource) -> Option<u64> {
    let len = source.len();
    if len < PREFIX + BLOCK as u64 || !(len - PREFIX).is_multiple_of(BLOCK as u64) {
        return None;
    }
    let pad = u64::from(*source.read_range(0..1).ok()?.first()?);
    (pad <= BLOCK as u64).then(|| len - PREFIX - pad)
}

/// The first 16 plain bytes of the KeepSafe file `source`.
fn first_block(source: &dyn DataSource, key: &[u8; KEY_LEN]) -> Option<Vec<u8>> {
    let raw = source.read_range(1..PREFIX + BLOCK as u64).ok()?;
    if raw.len() < 2 * BLOCK {
        return None;
    }
    let mut plain = raw[BLOCK..].to_vec();
    cbc::Decryptor::<aes::Aes128>::new_from_slices(key, &raw[..BLOCK])
        .ok()?
        .decrypt_padded::<NoPadding>(&mut plain)
        .ok()?;
    Some(plain)
}

/// The plain file of a KeepSafe vault file, read at random.
struct Plain {
    source: Arc<dyn DataSource>,
    key: [u8; KEY_LEN],
    size: u64,
    meta: SourceMetadata,
}

impl DataSource for Plain {
    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        // What is left after `offset` first: `offset + len` may not fit a `u64`.
        let n_wanted = (self.size - offset).min(buf.len() as u64) as usize;
        let end = offset + n_wanted as u64;
        let first = offset / BLOCK as u64;
        let last = (end - 1) / BLOCK as u64;
        // The ciphertext starts after `pad | IV`; block k's chaining block is k-1 (or the IV for k 0),
        // which sits one block earlier, i.e. at `1 + 16*k`.
        let from = 1 + first * BLOCK as u64;
        let to = (last + 2)
            .checked_mul(BLOCK as u64)
            .and_then(|t| t.checked_add(1))
            .ok_or_else(|| std::io::Error::other("KeepSafe file too long"))?;
        let raw = self.source.read_range(from..to)?;
        let blocks = (last - first + 1) as usize;
        if raw.len() < (blocks + 1) * BLOCK {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "KeepSafe file cut short",
            ));
        }
        let mut plain = raw[BLOCK..(blocks + 1) * BLOCK].to_vec();
        cbc::Decryptor::<aes::Aes128>::new_from_slices(&self.key, &raw[..BLOCK])
            .map_err(|_| std::io::Error::other("bad KeepSafe key"))?
            .decrypt_padded::<NoPadding>(&mut plain)
            .map_err(|_| std::io::Error::other("KeepSafe file not decryptable"))?;
        let start = (offset - first * BLOCK as u64) as usize;
        buf[..n_wanted].copy_from_slice(&plain[start..start + n_wanted]);
        Ok(n_wanted)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.meta
    }
}

/// The plain file of the KeepSafe file `source` when `name` is one the case holds the key of.
pub(super) fn items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let size = plain_size(source.as_ref())?;
    // Among the keys of the name (two vaults of the case may have a file of that name), the one whose
    // plain file begins as a picture, a video or a document: a KeepSafe file has no MAC, a wrong key
    // would only give noise -- and a file of something else that has the name is left alone.
    let (entry, key) = attachment_keys::get_all(name?).into_iter().find_map(|e| {
        let key: [u8; KEY_LEN] = e.key.as_slice().try_into().ok()?;
        first_block(source.as_ref(), &key)
            .filter(|h| super::looks_like_vault_file(h))
            .map(|_| (e, key))
    })?;
    let shown = entry
        .title
        .clone()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| name.unwrap_or("vault-file").to_string());
    let (src, label) = (Arc::clone(source), shown.clone());
    let content = Content::Lazy(Box::new(move || {
        let mut meta = src.metadata().clone();
        meta.display_name = label.clone();
        meta.size = size;
        meta.readonly_verified = true;
        Ok(Box::new(Plain {
            source: Arc::clone(&src),
            key,
            size,
            meta,
        }) as Box<dyn DataSource>)
    }));
    Some(vec![element(
        shown,
        size,
        content,
        vec![field(
            "Embedded in",
            "KeepSafe picture (encrypted in the vault)",
        )],
    )])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    fn seal(plain: &[u8], key: &[u8; KEY_LEN], iv: &[u8; BLOCK]) -> Vec<u8> {
        use aes::cipher::BlockModeEncrypt;
        let pad = BLOCK - plain.len() % BLOCK;
        let pad = if pad == BLOCK { 0 } else { pad };
        let mut body = plain.to_vec();
        body.extend(std::iter::repeat_n(0u8, pad));
        let len = body.len();
        cbc::Encryptor::<aes::Aes128>::new_from_slices(key, iv)
            .unwrap()
            .encrypt_padded::<NoPadding>(&mut body, len)
            .unwrap();
        let mut out = vec![pad as u8];
        out.extend_from_slice(iv);
        out.extend(body);
        out
    }

    /// A JPEG's first bytes, then filler.
    fn picture(len: usize) -> Vec<u8> {
        let mut p = vec![0xff, 0xd8, 0xff, 0xe0];
        p.extend((4..len).map(|i| (i * 7 % 251) as u8));
        p
    }

    fn entry(key: [u8; KEY_LEN]) -> attachment_keys::Entry {
        attachment_keys::Entry {
            key: key.to_vec(),
            size: 0,
            title: None,
            block: None,
            app: Some("KeepSafe"),
            encoding: None,
        }
    }

    /// Two vaults of the case have a file of the same name: each opens with its own key, the other's
    /// key is not tried on it; a file of that name that is no vault's picture opens with neither.
    #[test]
    fn of_two_keys_of_one_name_the_one_that_gives_a_picture_opens_the_file() {
        let _keys = crate::crypto::attachment_keys::test_lock();
        let (k1, k2) = ([1u8; KEY_LEN], [2u8; KEY_LEN]);
        let iv = [5u8; BLOCK];
        attachment_keys::set_all([
            ("Ab123:100".to_string(), entry(k1)),
            ("Ab123:100".to_string(), entry(k2)),
        ]);
        let first: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal(&picture(100), &k1, &iv)));
        let second: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal(&picture(300), &k2, &iv)));
        for (src, len) in [(first, 100), (second, 300)] {
            let got = items(&src, Some("Ab123:100")).unwrap();
            let Content::Lazy(open) = &got[0].content else {
                panic!()
            };
            let plain = open().unwrap();
            assert_eq!(plain.len(), len);
            assert_eq!(plain.read_range(0..4).unwrap(), [0xff, 0xd8, 0xff, 0xe0]);
        }
        // Another file of that name (not a picture under either key): left alone.
        let other: Arc<dyn DataSource> = Arc::new(BytesSource::new(seal(&[0x41; 64], &k1, &iv)));
        assert!(items(&other, Some("Ab123:100")).is_none());
        attachment_keys::clear();
    }

    #[test]
    fn a_vault_file_decrypts_at_random_and_its_padding_tells_its_size() {
        let _keys = crate::crypto::attachment_keys::test_lock();
        let key = [7u8; KEY_LEN];
        let iv = [9u8; BLOCK];
        let plain = picture(1000);
        let sealed = seal(&plain, &key, &iv);
        attachment_keys::set(
            [(
                "P:100".to_string(),
                attachment_keys::Entry {
                    key: key.to_vec(),
                    size: 0,
                    title: Some("IMG.jpeg".into()),
                    block: None,
                    app: Some("KeepSafe"),
                    encoding: None,
                },
            )]
            .into_iter()
            .collect(),
        );
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed));
        let got = items(&src, Some("P:100")).unwrap();
        assert_eq!(got.len(), 1);
        let Content::Lazy(open) = &got[0].content else {
            panic!()
        };
        let decoded = open().unwrap();
        assert_eq!(decoded.len(), 1000);
        assert_eq!(decoded.read_range(0..1000).unwrap(), plain);
        // A read in the middle, crossing blocks.
        assert_eq!(decoded.read_range(17..60).unwrap(), plain[17..60]);
        // No key for this name: nothing.
        assert!(items(&src, Some("other")).is_none());
        attachment_keys::clear();
    }
}
