use aes::cipher::BlockModeEncrypt;

use super::*;
use crate::crypto::bitlocker::keys::FvekMaterial;

fn fvek(method: u32, key_data: Vec<u8>) -> FvekMaterial {
    FvekMaterial {
        encryption_method: method,
        key_data,
    }
}

#[test]
fn elephant_diffuser_methods_are_rejected_with_a_clear_error() {
    let err = SectorCipher::from_fvek(&fvek(ENC_AES128_CBC_DIFFUSER, vec![0u8; 32])).unwrap_err();
    assert!(err.to_string().contains("Diffuser"));
    let err = SectorCipher::from_fvek(&fvek(ENC_AES256_CBC_DIFFUSER, vec![0u8; 64])).unwrap_err();
    assert!(err.to_string().contains("Diffuser"));
}

#[test]
fn an_unrecognized_encryption_method_is_rejected() {
    assert!(SectorCipher::from_fvek(&fvek(0x1234, vec![0u8; 32])).is_err());
}

#[test]
fn aes_256_cbc_round_trips_a_sector_encrypted_the_libbde_way() {
    let key = [0x11u8; 32];
    let sector_offset: u64 = 0x2000;
    let plaintext = [0x42u8; 512];

    // Encrypt exactly as `libbde` documents: IV = AES-ECB(FVEK, LE(offset)),
    // then AES-CBC(FVEK) -- built directly against the `aes`/`cbc` crates
    // here (not through `SectorCipher`, which only exposes decrypt) so this
    // test is an independent check of `decrypt_cbc`'s IV derivation.
    let mut iv = [0u8; 16];
    iv[0..8].copy_from_slice(&sector_offset.to_le_bytes());
    let ecb = Aes256::new(&key.into());
    let mut iv_block = iv.into();
    ecb.encrypt_block(&mut iv_block);
    let iv_bytes: [u8; 16] = iv_block.into();

    let mut ciphertext = plaintext;
    let encryptor =
        <cbc::Encryptor<Aes256> as InnerIvInit>::inner_iv_init(ecb.clone(), &iv_bytes.into());
    encryptor
        .encrypt_padded::<NoPadding>(&mut ciphertext, plaintext.len())
        .unwrap();

    let cipher = SectorCipher::from_fvek(&fvek(ENC_AES256_CBC, key.to_vec())).unwrap();
    let mut buf = ciphertext;
    cipher.decrypt_sector(sector_offset, 512, &mut buf);

    assert_eq!(buf, plaintext);
}

#[test]
fn aes_256_xts_round_trips_a_sector_encrypted_the_libbde_way() {
    let key1 = [0x22u8; 32];
    let key2 = [0x33u8; 32];
    let sector_offset: u64 = 3 * 512; // logical sector index 3
    let plaintext = [0x99u8; 512];

    let xts = Xts128::new(Aes256::new(&key1.into()), Aes256::new(&key2.into()));
    let mut ciphertext = plaintext;
    xts.encrypt_sector(&mut ciphertext, get_tweak_default(3));

    let mut key_data = Vec::new();
    key_data.extend_from_slice(&key1);
    key_data.extend_from_slice(&key2);
    let cipher = SectorCipher::from_fvek(&fvek(ENC_AES256_XTS, key_data)).unwrap();
    let mut buf = ciphertext;
    cipher.decrypt_sector(sector_offset, 512, &mut buf);

    assert_eq!(buf, plaintext);
}
