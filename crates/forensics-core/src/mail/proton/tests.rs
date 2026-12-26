use super::*;

/// `value` locked the way the application does (CTR is its own inverse).
fn lock(value: &Value, key: &[u8; 32], iv: [u8; 16]) -> Vec<u8> {
    use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
    let mut plain = Vec::new();
    value.to_writer_binary(&mut plain).unwrap();
    let cipher = aes::Aes256::new(&Array::from(*key));
    let mut counter = u128::from_be_bytes(iv);
    let mut out = iv.to_vec();
    for chunk in plain.chunks(16) {
        let mut stream = Array::from(counter.to_be_bytes());
        cipher.encrypt_block(&mut stream);
        out.extend(chunk.iter().zip(stream.iter()).map(|(c, k)| c ^ k));
        counter = counter.wrapping_add(1);
    }
    out
}

#[test]
fn a_locked_string_opens_with_the_main_key_only() {
    let key = [7u8; 32];
    // An IV near the counter's end: the carry crosses into the next bytes.
    let iv = [0xffu8; 16];
    let subject = "iOS 16 Test Message — a subject long enough to span blocks";
    let sealed = lock(&Value::Array(vec![Value::String(subject.into())]), &key, iv);
    assert_eq!(unlock_string(&sealed, &key).as_deref(), Some(subject));
    assert_eq!(unlock_string(&sealed, &[8u8; 32]), None);
    assert_eq!(unlock_string(&sealed[..10], &key), None);
    assert_eq!(unlock_string(&sealed, &key[..16]), None);
    // A structure is the list's own value.
    let mut d = plist::Dictionary::new();
    d.insert("a".into(), Value::Integer(1.into()));
    let sealed = lock(&Value::Dictionary(d), &key, [1u8; 16]);
    assert!(unlock(&sealed, &key).unwrap().as_dictionary().is_some());
}

#[test]
fn preferences_without_the_keys_give_nothing() {
    let mut d = plist::Dictionary::new();
    d.insert("other".into(), Value::Integer(1.into()));
    let mut bytes = Vec::new();
    Value::Dictionary(d).to_writer_binary(&mut bytes).unwrap();
    assert!(keys(&bytes, &[7u8; 32]).is_none());
    assert!(keys(b"not a plist", &[7u8; 32]).is_none());
}

/// The real chain (`FORENSICS_PROTON_PREFS`: the group's preferences; `FORENSICS_PROTON_KEY`: the main key
/// in hexadecimal; `FORENSICS_PROTON_BODY`, optional: an armored body to open).
#[test]
#[ignore]
fn real_proton_keys() {
    let (Ok(prefs), Ok(key)) = (
        std::env::var("FORENSICS_PROTON_PREFS"),
        std::env::var("FORENSICS_PROTON_KEY"),
    ) else {
        return;
    };
    let key: Vec<u8> = (0..key.len() / 2)
        .map(|i| u8::from_str_radix(&key[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let k = keys(&std::fs::read(prefs).unwrap(), &key).unwrap();
    println!(
        "account {:?}: {} keys, {} opened",
        k.account, k.found, k.opened
    );
    if let Ok(body) = std::env::var("FORENSICS_PROTON_BODY") {
        let d = k
            .ring
            .decrypt(
                &std::fs::read(body).unwrap(),
                &[],
                &crate::mail::pgp::PublicRing::default(),
            )
            .unwrap();
        println!("{}", String::from_utf8_lossy(&d.plaintext));
    }
}
