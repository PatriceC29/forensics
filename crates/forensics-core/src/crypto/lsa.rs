//! The machine's secrets in the registry: the **boot key** (scattered over the
//! class names of four keys of SYSTEM's `Lsa`), the **LSA key** (`PolEKList` of
//! SECURITY, AES-256 under a key derived from the boot key) and the LSA
//! secrets (`Policy\Secrets\<name>\CurrVal`, the same way under the LSA key).
//! `DPAPI_SYSTEM` is the one that matters here: its two halves open the master
//! keys of the machine and of `SYSTEM`, hence what Windows protected for itself
//! (the Wi-Fi keys of `Wlansvc`).
//!
//! Windows Vista and later (AES). The layouts are those `impacket`'s
//! `secretsdump` documents ([MS-LSAD]). Everything is bounded by the bytes
//! actually there; nothing panics on a damaged hive.

use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
use sha2::{Digest, Sha256};

use crate::registry::Hive;

/// The boot key, from SYSTEM.
pub fn boot_key(system: &Hive) -> Option<[u8; 16]> {
    const ORDER: [usize; 16] = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];
    let current = system
        .key("Select")
        .and_then(|k| system.value(&k, "Current"))
        .and_then(|v| v.as_u32())
        .unwrap_or(1);
    let lsa = system.key(&format!("ControlSet{current:03}\\Control\\Lsa"))?;
    let mut raw = Vec::with_capacity(16);
    for name in ["JD", "Skew1", "GBG", "Data"] {
        let class = system.class_name(&system.subkey(&lsa, name)?)?;
        // Eight hexadecimal digits: four bytes.
        let digits = class.trim_end_matches('\0');
        for i in 0..4 {
            raw.push(u8::from_str_radix(digits.get(2 * i..2 * i + 2)?, 16).ok()?);
        }
    }
    let mut out = [0u8; 16];
    for (o, &i) in out.iter_mut().zip(&ORDER) {
        *o = *raw.get(i)?;
    }
    Some(out)
}

/// AES-256 in ECB (each block alone), as the LSA uses it.
fn aes_ecb(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(16) {
        let mut buf = block.to_vec();
        cbc::Decryptor::<aes::Aes256>::new_from_slices(key, &[0u8; 16])
            .ok()?
            .decrypt_padded::<NoPadding>(&mut buf)
            .ok()?;
        out.extend(buf);
    }
    Some(out)
}

/// An LSA structure of Vista and later (`version`, key id, algorithm, flags,
/// then 32 bytes of salt and the data) opened with `key`; the clear text is a
/// blob (`length`, 12 bytes, the secret), whose secret is returned.
fn open_secret(key: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let data = value.get(28..)?;
    let (salt, cipher) = (data.get(..32)?, data.get(32..)?);
    let mut sha = Sha256::new();
    sha.update(key);
    for _ in 0..1000 {
        sha.update(salt);
    }
    let clear = aes_ecb(&sha.finalize(), cipher)?;
    let len = u32::from_le_bytes(clear.get(..4)?.try_into().ok()?) as usize;
    clear.get(16..16usize.checked_add(len)?).map(<[u8]>::to_vec)
}

/// The LSA key, from SECURITY and the boot key.
pub fn lsa_key(security: &Hive, boot: &[u8; 16]) -> Option<Vec<u8>> {
    let list = security.key("Policy\\PolEKList")?;
    let value = security.value(&list, "")?;
    let secret = open_secret(boot, &value.data)?;
    secret.get(52..84).map(<[u8]>::to_vec)
}

/// The secret `name` (`CurrVal`), clear.
pub fn secret(security: &Hive, lsa_key: &[u8], name: &str) -> Option<Vec<u8>> {
    let key = security.key(&format!("Policy\\Secrets\\{name}\\CurrVal"))?;
    let value = security.value(&key, "")?;
    open_secret(lsa_key, &value.data)
}

/// The two halves of `DPAPI_SYSTEM`: (machine, user), 20 bytes each.
pub fn dpapi_system(system: &Hive, security: &Hive) -> Option<(Vec<u8>, Vec<u8>)> {
    let boot = boot_key(system)?;
    let lsa = lsa_key(security, &boot)?;
    let secret = secret(security, &lsa, "DPAPI_SYSTEM")?;
    Some((secret.get(4..24)?.to_vec(), secret.get(24..44)?.to_vec()))
}

#[cfg(test)]
mod tests {
    use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};

    use super::*;
    use crate::datasource::memory::BytesSource;
    use crate::registry::testing::Bins;

    #[test]
    fn boot_key_is_assembled_from_the_lsa_class_names() {
        // The same permutation `boot_key` applies, duplicated here so the test
        // catches a change to either side rather than trivially agreeing with it.
        const ORDER: [u8; 16] = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];
        let mut b = Bins::new();
        let piece = |j: u8| {
            format!(
                "{:02x}{:02x}{:02x}{:02x}",
                4 * j,
                4 * j + 1,
                4 * j + 2,
                4 * j + 3
            )
        };
        let keys: Vec<u32> = ["JD", "Skew1", "GBG", "Data"]
            .iter()
            .enumerate()
            .map(|(j, name)| b.nk_with_class(name, &piece(j as u8), 1_700_000_000))
            .collect();
        let lsa = b.nk("Lsa", &keys, &[], 1_700_000_000);
        let control = b.nk("Control", &[lsa], &[], 1_700_000_000);
        let cs001 = b.nk("ControlSet001", &[control], &[], 1_700_000_000);
        let root = b.nk("ROOT", &[cs001], &[], 1_700_000_000);
        let system = Hive::open(&BytesSource::new(b.file(root, false))).unwrap();
        // `raw[i] = i` here, so `boot_key[k] == ORDER[k]`.
        assert_eq!(boot_key(&system), Some(ORDER));
    }

    /// An LSA structure of Vista and later holding `secret` under `key`.
    fn seal(key: &[u8], secret: &[u8]) -> Vec<u8> {
        let salt = [7u8; 32];
        let mut sha = Sha256::new();
        sha.update(key);
        for _ in 0..1000 {
            sha.update(salt);
        }
        let mut clear = (secret.len() as u32).to_le_bytes().to_vec();
        clear.extend([0u8; 12]);
        clear.extend(secret);
        clear.resize(clear.len().div_ceil(16) * 16, 0);
        let mut cipher = Vec::new();
        for block in clear.chunks_exact(16) {
            let mut buf = block.to_vec();
            cbc::Encryptor::<aes::Aes256>::new_from_slices(&sha.clone().finalize(), &[0u8; 16])
                .unwrap()
                .encrypt_padded::<NoPadding>(&mut buf, 16)
                .unwrap();
            cipher.extend(buf);
        }
        let mut value = vec![0u8; 28];
        value.extend(salt);
        value.extend(cipher);
        value
    }

    #[test]
    fn a_secret_opens_with_its_key_and_only_with_it() {
        let key = [0x42u8; 32];
        let value = seal(&key, b"hello DPAPI_SYSTEM");
        assert_eq!(
            open_secret(&key, &value).as_deref(),
            Some(&b"hello DPAPI_SYSTEM"[..])
        );
        assert_ne!(
            open_secret(&[1u8; 32], &value).as_deref(),
            Some(&b"hello DPAPI_SYSTEM"[..])
        );
    }

    #[test]
    fn a_damaged_secret_never_panics() {
        let value = seal(&[9u8; 32], b"x");
        for cut in 0..value.len() {
            let _ = open_secret(&[9u8; 32], &value[..cut]);
        }
        // A length larger than the data.
        let mut bad = value.clone();
        bad[28 + 32..28 + 36].copy_from_slice(&u32::MAX.to_le_bytes());
        let _ = open_secret(&[9u8; 32], &bad);
    }

    /// `FORENSICS_LSA_DIR`: a folder with `SYSTEM`, `SECURITY` of a real machine.
    #[test]
    #[ignore]
    fn real_hives_give_the_dpapi_system_secret() {
        let Ok(dir) = std::env::var("FORENSICS_LSA_DIR") else {
            return;
        };
        let open = |name: &str| {
            let bytes = std::fs::read(format!("{dir}/{name}")).unwrap();
            Hive::open(&crate::datasource::memory::BytesSource::new(bytes)).unwrap()
        };
        let (system, security) = (open("SYSTEM"), open("SECURITY"));
        let boot = boot_key(&system);
        eprintln!("boot key: {:02x?}", boot);
        let lsa = boot.and_then(|b| lsa_key(&security, &b));
        eprintln!("lsa key: {}", lsa.as_ref().map_or(0, Vec::len));
        let secret = lsa.and_then(|k| super::secret(&security, &k, "DPAPI_SYSTEM"));
        eprintln!("DPAPI_SYSTEM: {:?}", secret.as_ref().map(Vec::len));
        if let (Some(secret), Ok(mk)) = (&secret, std::fs::read(format!("{dir}/masterkey"))) {
            let file = crate::crypto::dpapi::MasterKeyFile::parse(&mk);
            eprintln!("master key file parsed: {}", file.is_some());
            let key = file.and_then(|f| f.unlock_system(&secret[4..24], &secret[24..44]));
            eprintln!("master key: {:?}", key.as_ref().map(|k| k.len()));
            if let (Some(key), Ok(xml)) =
                (key, std::fs::read_to_string(format!("{dir}/profile.xml")))
            {
                let hex = xml
                    .split("<keyMaterial>")
                    .nth(1)
                    .and_then(|r| r.split('<').next())
                    .unwrap_or("");
                let bytes: Vec<u8> = (0..hex.len() / 2)
                    .filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
                    .collect();
                let blob = crate::crypto::dpapi::Blob::parse(&bytes);
                eprintln!(
                    "blob parsed: {} master {:?}",
                    blob.is_some(),
                    blob.as_ref().map(|b| b.master_key.clone())
                );
                let clear = blob.and_then(|b| b.decrypt(&key, None));
                eprintln!(
                    "clear: {:?}",
                    clear.map(|c| String::from_utf8_lossy(&c).to_string())
                );
            }
        }
    }
}
