//! WhatsApp's media as its servers hold them, and as the application's web
//! view caches what it downloaded (`LocalCache/EBWebView/Default/Cache/
//! Cache_Data`, the `.enc` responses of `media*.cdn.whatsapp.net`):
//! `AES-256-CBC(file, PKCS7) || HMAC-SHA-256(MAC key, IV || ciphertext)[..10]`.
//! The keys come from the message's `mediaKey` (32 bytes) by HKDF-SHA-256
//! without salt, the info naming the kind of media ("WhatsApp Image Keys"...):
//! 16 bytes of IV, 32 of cipher key, 32 of MAC key. A cached response is found
//! by its address, the message's `directPath` without its query.

use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::messenger::MessageKind;

/// The keys of one media as `crypto::attachment_keys` keeps them: the cipher
/// key (32), the IV (16), the MAC key (32).
pub const KEYS_LEN: usize = 80;
/// The MAC's bytes at the end of an encrypted media.
pub const MAC_LEN: usize = 10;
/// An encrypted media read whole to be checked and decrypted, at most.
pub const MAX_DECRYPTED: usize = 64 << 20;

/// The HKDF info of a kind of media; none for what has no file.
fn info(kind: &MessageKind) -> Option<&'static [u8]> {
    Some(match kind {
        MessageKind::Image | MessageKind::Sticker => b"WhatsApp Image Keys",
        MessageKind::Video | MessageKind::Gif => b"WhatsApp Video Keys",
        MessageKind::Audio => b"WhatsApp Audio Keys",
        MessageKind::Document => b"WhatsApp Document Keys",
        _ => return None,
    })
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// The keys of a media of `kind` whose message gives `media_key`.
pub fn keys(media_key: &[u8], kind: &MessageKind) -> Option<[u8; KEYS_LEN]> {
    if media_key.len() != 32 {
        return None;
    }
    let info = info(kind)?;
    // HKDF: extract with a salt of zeros, expand to 80 bytes.
    let prk = hmac(&[0u8; 32], &[media_key]);
    let mut okm = Vec::with_capacity(96);
    let mut last: Vec<u8> = Vec::new();
    for i in 1..=3u8 {
        last = hmac(&prk, &[&last, info, &[i]]).to_vec();
        okm.extend_from_slice(&last);
    }
    let mut out = [0u8; KEYS_LEN];
    out[..32].copy_from_slice(&okm[16..48]);
    out[32..48].copy_from_slice(&okm[..16]);
    out[48..].copy_from_slice(&okm[48..80]);
    Some(out)
}

/// Whether `enc` (the ciphertext and its MAC) is what `keys` sealed.
pub fn authentic(enc: &[u8], keys: &[u8]) -> bool {
    let (Some(iv), Some(mac_key)) = (keys.get(32..48), keys.get(48..KEYS_LEN)) else {
        return false;
    };
    let Some(cut) = enc.len().checked_sub(MAC_LEN).filter(|n| *n > 0) else {
        return false;
    };
    let (body, mac) = enc.split_at(cut);
    hmac(mac_key, &[iv, body])[..MAC_LEN] == *mac
}

/// The plain media of `enc`, when `keys` opens it.
pub fn decrypt(enc: &[u8], keys: &[u8]) -> Option<Vec<u8>> {
    if enc.len() > MAX_DECRYPTED || !authentic(enc, keys) {
        return None;
    }
    let mut body = enc[..enc.len() - MAC_LEN].to_vec();
    let n = cbc::Decryptor::<aes::Aes256>::new_from_slices(&keys[..32], &keys[32..48])
        .ok()?
        .decrypt_padded::<Pkcs7>(&mut body)
        .ok()?
        .len();
    body.truncate(n);
    Some(body)
}

/// The path of a media's address, from a message's `directPath` or a cache
/// entry's key: `/v/t62.7118-24/<…>.enc`, without host nor query.
pub fn path_of(url: &str) -> Option<&str> {
    // A cache key may carry its isolation prefix: the last address is the one.
    let url = url.rsplit(' ').next()?;
    let path = match url.find("://") {
        Some(at) => {
            let rest = &url[at + 3..];
            &rest[rest.find('/')?..]
        }
        None => url,
    };
    let path = path.split(['?', '#']).next()?;
    (path.starts_with('/') && path.len() > 1).then_some(path)
}

#[cfg(test)]
mod tests;
