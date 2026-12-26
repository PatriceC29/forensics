use super::*;
use aes::cipher::BlockModeEncrypt;

/// A media sealed the way WhatsApp does it, with `keys`.
fn seal(plain: &[u8], keys: &[u8; KEYS_LEN]) -> Vec<u8> {
    let mut buf = plain.to_vec();
    buf.resize(plain.len() + 16, 0);
    let n = cbc::Encryptor::<aes::Aes256>::new_from_slices(&keys[..32], &keys[32..48])
        .unwrap()
        .encrypt_padded::<Pkcs7>(&mut buf, plain.len())
        .unwrap()
        .len();
    buf.truncate(n);
    let mac = hmac(&keys[48..], &[&keys[32..48], &buf]);
    buf.extend_from_slice(&mac[..MAC_LEN]);
    buf
}

/// The derivation matches RFC 5869's HKDF (vector made with Python's
/// `hmac`, not with this code): mediaKey 32 bytes of 7, "WhatsApp
/// Image Keys".
#[test]
fn the_keys_are_hkdf_of_the_media_key() {
    let k = keys(&[7u8; 32], &MessageKind::Image).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    // IV, cipher key, MAC key: bytes 0..16, 16..48, 48..80 of the HKDF output.
    assert_eq!(hex(&k[32..48]), "ae2d1d58a0146c8cdde42f6e5e883c61");
    assert_eq!(
        hex(&k[..32]),
        "bf73a5f47f04306460c94876795b7745c95803437d90bd259bb3de126e420970"
    );
    // The kind changes the keys; what has no file has none.
    assert_ne!(keys(&[7u8; 32], &MessageKind::Video), Some(k));
    assert_eq!(
        keys(&[7u8; 32], &MessageKind::Sticker),
        Some(k),
        "a sticker is an image"
    );
    assert_eq!(keys(&[7u8; 32], &MessageKind::Text), None);
    assert_eq!(keys(&[7u8; 31], &MessageKind::Image), None);
}

#[test]
fn a_sealed_media_opens_with_its_keys_and_only_with_them() {
    let k = keys(&[3u8; 32], &MessageKind::Audio).unwrap();
    let plain = b"OggS a voice message".repeat(9);
    let enc = seal(&plain, &k);
    assert_eq!(decrypt(&enc, &k).as_deref(), Some(&plain[..]));
    let other = keys(&[4u8; 32], &MessageKind::Audio).unwrap();
    assert_eq!(decrypt(&enc, &other), None);
    // Damaged or cut short: refused, never a panic.
    let mut bad = enc.clone();
    bad[5] ^= 1;
    assert_eq!(decrypt(&bad, &k), None);
    for n in 0..enc.len() {
        assert_eq!(decrypt(&enc[..n], &k), None);
    }
    assert_eq!(decrypt(&enc, &k[..40]), None);
}

#[test]
fn a_media_is_found_by_the_path_of_its_address() {
    let direct = "/v/t62.7118-24/111111111_22222_n.enc?ccb=11-4&oh=01_Q5&oe=6A0&_nc_sid=5e03e0";
    let key = "1/0/_dk_https://whatsapp.com https://whatsapp.com https://media-abc1-1.cdn.whatsapp.net/v/t62.7118-24/111111111_22222_n.enc?ccb=11-4&oh=other";
    assert_eq!(
        path_of(direct),
        Some("/v/t62.7118-24/111111111_22222_n.enc")
    );
    assert_eq!(path_of(key), path_of(direct));
    assert_eq!(path_of("https://whatsapp.com"), None);
    assert_eq!(path_of(""), None);
}
