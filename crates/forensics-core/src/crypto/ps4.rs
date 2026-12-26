//! The internal disk of a PlayStation 4: a GPT whose partitions carry Sony's own
//! type GUIDs (`partition::gpt`, "PS4 user"...), each encrypted with AES-XTS-128
//! under the console's "EAP HDD key" -- 32 bytes, the data key then the tweak key,
//! 512-byte sectors. The key is not on the disk: it is taken from the console
//! itself (`eap_hdd_key.bin`, dumped from a console that runs homebrew), and kept
//! in the case's secrets as a key file (the 32 bytes) or as text (64 hexadecimal
//! digits).
//!
//! The sector number the tweak counts from depends on the model: the sector on the
//! whole disk on some, the sector within the partition on others. Both are tried,
//! and a key is taken only when a filesystem appears behind it (UFS for `user`,
//! `eap_user`, `system_data`...; FAT for `update`, `eap_vsh`): a wrong key or a
//! wrong origin gives noise, never a superblock. A sector of zeros on the disk was
//! never written: it reads as zeros, not as its decryption.
//!
//! Format: the layout PS-HDD-Tools describes (partition type GUIDs, key split,
//! sector size); no code taken from it.

use std::sync::{Arc, Mutex, PoisonError};

use aes::cipher::KeyInit;
use aes::Aes128;
use xts_mode::{get_tweak_default, Xts128};

use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::filesystem::FileSystemParser;

const SECTOR: usize = 512;
pub const KEY_LEN: usize = 32;

/// What `partition::gpt` calls a partition of a PlayStation 4's disk.
pub fn is_ps4_partition_type(label: &str) -> bool {
    label.starts_with("PS4 ")
}

/// Whether a GPT type GUID (upper case, as the OS reports it) is a PS4 one.
pub fn is_ps4_type_guid(guid: &str) -> bool {
    is_ps4_partition_type(&crate::partition::gpt::type_label(
        &guid.to_ascii_uppercase(),
    ))
}

/// The sector `start` (bytes) is on `disk`, when one of `disk`'s GPT entries
/// starting there is a PS4 partition.
pub fn partition_at(disk: &dyn DataSource, start: u64) -> Option<u64> {
    use crate::partition::{gpt::GptScheme, PartitionScheme};
    let entries = GptScheme.parse(disk).ok()?;
    entries
        .iter()
        .find(|e| e.start == start && is_ps4_partition_type(&e.partition_type))
        .map(|e| e.start / SECTOR as u64)
}

/// Where `partition` (a PS4 partition the OS lists on its own) starts on `disk`,
/// in sectors: the one PS4 entry of its size, or, of several, the one whose first
/// bytes are its own. When two places hold those same bytes (a pair of system
/// partitions holding the same system), the encryption does not depend on where
/// they are -- the tweak counts from the partition's start -- and either does.
pub fn locate_on_disk(disk: &dyn DataSource, partition: &dyn DataSource) -> Option<u64> {
    use crate::partition::{gpt::GptScheme, PartitionScheme};
    let len = partition.len();
    let same_size: Vec<_> = GptScheme
        .parse(disk)
        .ok()?
        .into_iter()
        .filter(|e| e.size == len && is_ps4_partition_type(&e.partition_type))
        .collect();
    let found = match same_size.as_slice() {
        [] => return None,
        [one] => one.start,
        several => {
            const HEAD: u64 = 64 * 1024;
            let head = partition.read_range(0..HEAD).ok()?;
            several
                .iter()
                .find(|e| {
                    disk.read_range(e.start..e.start + HEAD).ok().as_deref() == Some(&head[..])
                })?
                .start
        }
    };
    Some(found / SECTOR as u64)
}

/// The EAP HDD key held by a secret: its 32 bytes (a key file), or 64 hexadecimal
/// digits (typed or pasted; spaces, line ends and a `0x` prefix allowed). Anything
/// else is not one.
pub fn key_of_secret(data: &[u8]) -> Option<[u8; KEY_LEN]> {
    if data.len() == KEY_LEN {
        return data.try_into().ok();
    }
    let text = std::str::from_utf8(data).ok()?;
    let text = text.trim();
    let text = text.strip_prefix("0x").unwrap_or(text);
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.len() != KEY_LEN * 2 {
        return None;
    }
    let mut key = [0u8; KEY_LEN];
    for (i, pair) in digits.chunks(2).enumerate() {
        key[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(key)
}

/// `partition` (a partition of a PS4 disk, starting at sector `first_lba` of the
/// disk) decrypted with `key`, when a filesystem appears behind it -- with the
/// tweak counted from the disk's start, then from the partition's. `None`: not
/// this key (or a partition with no filesystem, the swap).
pub fn unlock(
    partition: Arc<dyn DataSource>,
    first_lba: u64,
    key: &[u8; KEY_LEN],
) -> Option<Arc<dyn DataSource>> {
    let mut bases = vec![first_lba];
    if first_lba != 0 {
        bases.push(0);
    }
    for base in bases {
        let source = Arc::new(Ps4Source::new(partition.clone(), key, base));
        if holds_a_filesystem(source.as_ref()) {
            return Some(source);
        }
    }
    None
}

/// The key every PS4 (system 4.50 and later) and PS5 encrypts a "USB extended
/// storage"'s header with: the data key, then the tweak key (psdevwiki, "PS4-PS5 USB
/// Extended Storage Key").
const EXTENDED_STORAGE_KEY: [u8; KEY_LEN] = [
    0x72, 0x13, 0x19, 0x74, 0x52, 0xC6, 0xCC, 0x7E, 0xC8, 0xA3, 0xC0, 0x6C, 0x3E, 0x22, 0xF9, 0x1A,
    0x76, 0x17, 0xB6, 0xE7, 0xA9, 0x73, 0x60, 0xFC, 0x4C, 0x67, 0xBF, 0x38, 0xD0, 0x7F, 0xD7, 0x2D,
];
const EXTENDED_STORAGE_MAGIC: &[u8] = b"ExtHDD::MetaData";

/// A disk a PS4 or a PS5 formatted as "USB extended storage", decrypted: the whole
/// disk is one UFS2 volume, AES-XTS-128 from its first sector, under a key of its
/// own that needs no secret. Sector 0, decrypted with [`EXTENDED_STORAGE_KEY`],
/// begins with `ExtHDD::MetaData`; HMAC-SHA-256 of its bytes 0x20..0x40, keyed by
/// the tweak key then the data key, is the disk's key with its halves swapped (the
/// data key is the digest's second half). `None` for any other disk.
pub fn extended_storage(disk: Arc<dyn DataSource>) -> Option<Arc<dyn DataSource>> {
    let key = extended_storage_key(disk.as_ref())?;
    unlock(disk, 0, &key)
}

fn extended_storage_key(disk: &dyn DataSource) -> Option<[u8; KEY_LEN]> {
    use hmac::{Hmac, Mac};
    let mut head: [u8; 64] = disk.read_range(0..64).ok()?.try_into().ok()?;
    let half = |r: std::ops::Range<usize>| {
        let k: &[u8; 16] = EXTENDED_STORAGE_KEY[r].try_into().expect("16 bytes");
        Aes128::new(k.into())
    };
    Xts128::new(half(0..16), half(16..32)).decrypt_sector(&mut head, get_tweak_default(0));
    if !head.starts_with(EXTENDED_STORAGE_MAGIC) {
        return None;
    }
    let (data, tweak) = EXTENDED_STORAGE_KEY.split_at(16);
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&[tweak, data].concat()).ok()?;
    mac.update(&head[0x20..0x40]);
    let digest = mac.finalize().into_bytes();
    let mut key = [0u8; KEY_LEN];
    key[..16].copy_from_slice(&digest[16..]);
    key[16..].copy_from_slice(&digest[..16]);
    Some(key)
}

fn holds_a_filesystem(source: &dyn DataSource) -> bool {
    use crate::filesystem::{exfat::ExFatParser, fat::FatParser, ufs::UfsParser};
    let parsers: [&dyn FileSystemParser; 3] = [&UfsParser, &FatParser, &ExFatParser];
    parsers.iter().any(|p| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.detect(source))).unwrap_or(false)
    })
}

/// A PS4 partition's decrypted bytes, as an ordinary [`DataSource`].
pub struct Ps4Source {
    parent: Arc<dyn DataSource>,
    xts: Xts128<Aes128>,
    /// The tweak of the partition's first sector.
    base: u64,
    /// The last run of sectors decrypted: filesystem readers re-read the same one a lot.
    last: Mutex<Option<(u64, Vec<u8>)>>,
    metadata: SourceMetadata,
}

impl Ps4Source {
    pub fn new(parent: Arc<dyn DataSource>, key: &[u8; KEY_LEN], base: u64) -> Self {
        let half = |r: std::ops::Range<usize>| {
            let k: &[u8; 16] = key[r].try_into().expect("16 bytes");
            Aes128::new(k.into())
        };
        let metadata = SourceMetadata {
            display_name: "PS4 partition".into(),
            backend_kind: BackendKind::Ps4Volume,
            origin_path: None,
            size: parent.len(),
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: parent.metadata().readonly_verified,
            platform_attributes: Default::default(),
        };
        Self {
            xts: Xts128::new(half(0..16), half(16..32)),
            parent,
            base,
            last: Mutex::new(None),
            metadata,
        }
    }
}

impl DataSource for Ps4Source {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn sequential(&self) -> bool {
        self.parent.sequential()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let size = self.metadata.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset) as usize;
        let first = offset / SECTOR as u64;
        let last = (offset + want as u64 - 1) / SECTOR as u64;
        let n = (last - first + 1) as usize;
        let cached = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(s, d)| {
                *s <= first && (first - s + n as u64) * SECTOR as u64 <= d.len() as u64
            })
            .map(|(s, d)| {
                let from = ((first - s) as usize) * SECTOR;
                d[from..from + n * SECTOR].to_vec()
            });
        let data = match cached {
            Some(d) => d,
            None => {
                let mut data = vec![0u8; n * SECTOR];
                let mut got = 0;
                while got < data.len() {
                    let k = self
                        .parent
                        .read_at(first * SECTOR as u64 + got as u64, &mut data[got..])?;
                    if k == 0 {
                        break;
                    }
                    got += k;
                }
                data[got..].fill(0);
                for (i, sector) in data.chunks_mut(SECTOR).enumerate() {
                    if sector.iter().all(|&b| b == 0) {
                        continue;
                    }
                    let tweak = u128::from(self.base) + u128::from(first) + i as u128;
                    self.xts.decrypt_sector(sector, get_tweak_default(tweak));
                }
                // Small runs only: a superblock, an inode block, a directory.
                if n * SECTOR <= 64 * 1024 {
                    *self.last.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some((first, data.clone()));
                }
                data
            }
        };
        let start = (offset - first * SECTOR as u64) as usize;
        buf[..want].copy_from_slice(&data[start..start + want]);
        Ok(want)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    const KEY: [u8; KEY_LEN] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe,
        0x0f, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d,
        0x1e, 0x0f,
    ];

    /// `plain` encrypted as a PS4 partition whose tweak starts at `base`.
    fn encrypt(plain: &[u8], base: u64) -> Vec<u8> {
        encrypt_with(&KEY, plain, base)
    }

    fn encrypt_with(key: &[u8; KEY_LEN], plain: &[u8], base: u64) -> Vec<u8> {
        let xts = Xts128::new(
            Aes128::new((&<[u8; 16]>::try_from(&key[..16]).unwrap()).into()),
            Aes128::new((&<[u8; 16]>::try_from(&key[16..]).unwrap()).into()),
        );
        let mut out = plain.to_vec();
        for (i, s) in out.chunks_mut(SECTOR).enumerate() {
            if s.iter().all(|&b| b == 0) {
                continue;
            }
            xts.encrypt_sector(s, get_tweak_default(u128::from(base) + i as u128));
        }
        out
    }

    fn mount(source: Arc<dyn DataSource>) -> Box<dyn crate::filesystem::FileSystem> {
        crate::filesystem::ufs::UfsParser.mount(source).unwrap()
    }

    #[test]
    fn a_partition_opens_with_its_key_whichever_sector_the_tweak_counts_from() {
        let plain = crate::filesystem::ufs::tests::ufs2_volume();
        let first_lba = 0x2000;
        for base in [first_lba, 0] {
            let cipher: Arc<dyn DataSource> = Arc::new(BytesSource::new(encrypt(&plain, base)));
            assert!(!holds_a_filesystem(cipher.as_ref()));
            let open = unlock(cipher, first_lba, &KEY).expect("opened");
            let back = open.read_range(0..plain.len() as u64).unwrap();
            assert!(back == plain, "tweak from {base}");
            let fs = mount(open);
            assert!(fs.read_dir("/").unwrap().len() > 2);
        }
    }

    #[test]
    fn a_ps4_partition_is_found_on_its_disk() {
        use crate::partition::gpt::tests::build_gpt_image_of;
        const USER: &str = "C638477A-E002-4B57-A454-A27FB63A33A8";
        const SYSTEM_EX: &str = "DC85025F-A694-4109-BE44-FA0C063E8B81";
        const LINUX: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
        let mut disk = build_gpt_image_of(
            &[
                (SYSTEM_EX, 64, 191, "a"),
                (SYSTEM_EX, 192, 319, "b"),
                (USER, 320, 575, "c"),
                (LINUX, 576, 703, "d"),
            ],
            1024,
            SECTOR,
        );
        // The two system_ex differ in their first bytes, as encrypted ones do.
        disk[64 * SECTOR] = 1;
        disk[192 * SECTOR] = 2;
        let part = |first: usize, last: usize| {
            BytesSource::new(disk[first * SECTOR..(last + 1) * SECTOR].to_vec())
        };
        let source = BytesSource::new(disk.clone());
        assert_eq!(partition_at(&source, 320 * SECTOR as u64), Some(320));
        assert_eq!(
            partition_at(&source, 576 * SECTOR as u64),
            None,
            "not a PS4 one"
        );
        assert_eq!(locate_on_disk(&source, &part(192, 319)), Some(192));
        assert_eq!(locate_on_disk(&source, &part(64, 191)), Some(64));
        assert_eq!(locate_on_disk(&source, &part(320, 575)), Some(320));
        assert_eq!(locate_on_disk(&source, &part(576, 703)), None);
        // Both system_ex alike: either place.
        let mut alike = disk.clone();
        alike[192 * SECTOR] = 1;
        let alike_source = BytesSource::new(alike.clone());
        let found = locate_on_disk(
            &alike_source,
            &BytesSource::new(alike[192 * SECTOR..320 * SECTOR].to_vec()),
        );
        assert_eq!(found, Some(64));
        assert!(is_ps4_type_guid(&USER.to_ascii_lowercase()));
        assert!(!is_ps4_type_guid(LINUX));
    }

    /// A PS4 disk attached to this machine (`FORENSICS_PS4_DISK=/dev/disk5`): its
    /// partitions are told and named from what the OS says, without reading them.
    #[test]
    #[ignore]
    fn real_ps4_disk_partitions_are_told_by_the_os() {
        use crate::datasource::device_enum;
        let Ok(disk) = std::env::var("FORENSICS_PS4_DISK") else {
            return;
        };
        let devices = device_enum::list_devices().unwrap();
        let parts: Vec<_> = devices
            .iter()
            .filter(|d| d.parent_device_id.as_deref() == Some(disk.as_str()))
            .collect();
        assert!(!parts.is_empty());
        for d in parts {
            let guid = device_enum::partition_type_guid(&d.device_id);
            eprintln!("{} {:?} {}", d.device_id, guid, d.display_name);
            assert!(
                guid.is_some_and(|g| is_ps4_type_guid(&g)),
                "{}",
                d.device_id
            );
            assert!(d.display_name.starts_with("PS4 "), "{}", d.display_name);
        }
    }

    /// `testdata/ps4_fat.img.gz`: `fat_root_names.img` encrypted with `KEY` as a
    /// partition starting at sector 0x1000 of its disk (an `update`, FAT).
    #[test]
    fn the_fat_fixture_opens_with_its_key() {
        use std::io::Read;
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ps4_fat.img.gz");
        let mut bytes = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
            .read_to_end(&mut bytes)
            .unwrap();
        let cipher: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
        assert!(!holds_a_filesystem(cipher.as_ref()));
        let open = unlock(cipher.clone(), 0x1000, &KEY).expect("opened");
        let fs = crate::filesystem::fat::FatParser.mount(open).unwrap();
        assert!(!fs.read_dir("/").unwrap().is_empty());
        assert!(unlock(cipher, 0x1001, &KEY).is_none());
    }

    /// A UFS2 volume made into an extended storage disk: its sector 0 a header under
    /// the common key, the rest under the key the header gives.
    #[test]
    fn an_extended_storage_disk_opens_with_no_secret() {
        let plain = crate::filesystem::ufs::tests::ufs2_volume();
        assert!(plain[..SECTOR].iter().all(|&b| b == 0), "sector 0 is free");
        let mut header = vec![0u8; SECTOR];
        header[..16].copy_from_slice(EXTENDED_STORAGE_MAGIC);
        header[0x20..0x40].copy_from_slice(&[0x5a; 32]);
        let header = encrypt_with(&EXTENDED_STORAGE_KEY, &header, 0);
        let disk_key = extended_storage_key(&BytesSource::new(header.clone())).expect("a header");
        let mut disk = encrypt_with(&disk_key, &plain, 0);
        disk[..SECTOR].copy_from_slice(&header);
        let disk: Arc<dyn DataSource> = Arc::new(BytesSource::new(disk));
        let open = extended_storage(disk.clone()).expect("opened");
        assert!(open.read_range(SECTOR as u64..plain.len() as u64).unwrap() == plain[SECTOR..]);
        assert!(mount(open).read_dir("/").unwrap().len() > 2);
        // Another seed gives another key: the header is what opens the disk.
        let mut other = disk.read_range(0..disk.len()).unwrap();
        other[0x30] ^= 1;
        assert!(extended_storage(Arc::new(BytesSource::new(other))).is_none());
        // A UFS volume in the clear, or the plain internal partition, is not one.
        assert!(extended_storage(Arc::new(BytesSource::new(plain.clone()))).is_none());
        assert!(extended_storage(Arc::new(BytesSource::new(encrypt(&plain, 0)))).is_none());
    }

    /// An extended storage disk (`FORENSICS_PS4_EXT=/path/disk.dd`): opened, its root
    /// listed.
    #[test]
    #[ignore]
    fn real_ps4_extended_storage_opens() {
        let Ok(path) = std::env::var("FORENSICS_PS4_EXT") else {
            return;
        };
        let disk: Arc<dyn DataSource> = Arc::new(
            crate::datasource::file_source::FileDataSource::open_with_kind(
                std::path::Path::new(&path),
                BackendKind::RawImage,
            )
            .unwrap(),
        );
        let fs = mount(extended_storage(disk).expect("an extended storage disk"));
        let mut stack = vec![("/".to_string(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            for e in fs.read_dir(&dir).unwrap() {
                eprintln!(
                    "{}{} {} {:?}",
                    "  ".repeat(depth),
                    e.name,
                    e.logical_size,
                    e.modified
                );
                if e.is_dir && depth < 3 && e.name != "." && e.name != ".." {
                    stack.push((
                        format!("{}/{}", dir.trim_end_matches('/'), e.name),
                        depth + 1,
                    ));
                }
            }
        }
    }

    #[test]
    fn a_wrong_key_opens_nothing() {
        let plain = crate::filesystem::ufs::tests::ufs2_volume();
        let cipher: Arc<dyn DataSource> = Arc::new(BytesSource::new(encrypt(&plain, 7)));
        let mut wrong = KEY;
        wrong[31] ^= 1;
        assert!(unlock(cipher.clone(), 7, &wrong).is_none());
        // Nor the right key from an origin no model uses.
        assert!(unlock(cipher, 8, &KEY).is_none());
    }

    #[test]
    fn a_key_is_its_bytes_or_its_hexadecimal_digits() {
        assert_eq!(key_of_secret(&KEY), Some(KEY));
        let hex: String = KEY.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(key_of_secret(hex.as_bytes()), Some(KEY));
        let spaced = format!(
            "0x{}\n",
            hex.as_bytes()
                .chunks(8)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert_eq!(key_of_secret(spaced.as_bytes()), Some(KEY));
        assert_eq!(key_of_secret(b"password"), None);
        assert_eq!(key_of_secret(&KEY[..16]), None);
        assert_eq!(key_of_secret(&[b'z'; 64]), None);
    }

    #[test]
    fn damaged_ps4_partitions_never_panic() {
        let plain = crate::filesystem::ufs::tests::ufs2_volume();
        let mut seed = 0x9e37_79b9u64;
        for round in 0..64 {
            let mut bytes = encrypt(&plain, 0);
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            bytes.truncate((seed as usize) % (bytes.len() + 1));
            for _ in 0..round {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                if !bytes.is_empty() {
                    let i = (seed >> 16) as usize % bytes.len();
                    bytes[i] ^= (seed >> 8) as u8;
                }
            }
            let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
            if let Some(open) = unlock(source, 0, &KEY) {
                let mut buf = vec![0u8; 4096];
                let _ = open.read_at(0, &mut buf);
            }
        }
    }
}
