//! Hives built here byte by byte (the layout of the specification) and, when
//! `FORENSICS_WINDOWS_E01` names a Windows image, the real ones.

use std::sync::Arc;

use super::testing::*;
use super::*;
use crate::datasource::memory::BytesSource;

fn sample() -> Vec<u8> {
    let mut b = Bins::new();
    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let v = [
        b.vk("", 4, &7u32.to_le_bytes()),
        b.vk("Name", 1, &utf16z("héllo")),
        b.vk("Blob", 3, &big),
        b.vk(
            "Multi",
            7,
            &utf16z("a\0b")
                .iter()
                .copied()
                .chain([0, 0])
                .collect::<Vec<_>>(),
        ),
        b.vk("Big", 11, &9_000_000_000u64.to_le_bytes()),
    ];
    let alpha = b.nk("Alpha", &[], &v, 1_700_000_100);
    let beta = b.nk("Beta", &[], &[], 1_700_000_200);
    let root = b.nk("ROOT", &[alpha, beta], &[], 1_700_000_300);
    b.file(root, false)
}

fn open(bytes: Vec<u8>) -> Result<Hive, ForensicsError> {
    Hive::open(&BytesSource::new(bytes))
}

#[test]
fn keys_and_values_read_back() {
    let h = open(sample()).unwrap();
    assert!(!h.dirty);
    assert_eq!(h.last_written.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(h.name, "\\SystemRoot\\x\\NTUSER.DAT");
    let root = h.root().unwrap();
    assert_eq!(root.name, "ROOT");
    let names: Vec<String> = h.subkeys(&root).into_iter().map(|k| k.name).collect();
    assert_eq!(names, ["Alpha", "Beta"]);

    // Paths: no case, either separator.
    let alpha = h.key("alpha").unwrap();
    assert_eq!(alpha.last_written.as_deref(), Some("2023-11-14 22:15:00"));
    assert!(h.key("Alpha\\Nothing").is_none());

    assert_eq!(h.value(&alpha, "").unwrap().as_u32(), Some(7));
    let name = h.value(&alpha, "NAME").unwrap();
    assert_eq!(name.as_string().as_deref(), Some("héllo"));
    assert_eq!(name.display(), "héllo");
    assert_eq!(
        h.value(&alpha, "Multi").unwrap().as_multi_string().unwrap(),
        ["a", "b"]
    );
    assert_eq!(
        h.value(&alpha, "Big").unwrap().as_u64(),
        Some(9_000_000_000)
    );
    // Big data, split over several cells, comes back whole.
    let blob = h.value(&alpha, "Blob").unwrap();
    assert_eq!(blob.data.len(), 40_000);
    assert!(blob
        .data
        .iter()
        .enumerate()
        .all(|(i, &b)| b == (i % 251) as u8));
    assert_eq!(h.values(&alpha).len(), 5);
    assert_eq!(h.value(&alpha, "Blob").unwrap().kind_name(), "REG_BINARY");
}

#[test]
fn a_hive_written_halfway_is_flagged() {
    let mut b = Bins::new();
    let root = b.nk("ROOT", &[], &[], 0);
    assert!(open(b.file(root, true)).unwrap().dirty);
}

#[test]
fn what_is_not_a_hive_is_refused() {
    assert!(open(vec![0u8; 8192]).is_err());
    assert!(open(b"regf".to_vec()).is_err());
}

/// Corrupt or crafted hives never panic, hang or allocate wildly: every
/// prefix and a byte-flipped copy of a hive walk to the end.
#[test]
fn damaged_hives_never_panic() {
    fn walk(h: &Hive, k: &Key, depth: usize, seen: &mut usize) {
        *seen += 1;
        if depth > 32 || *seen > 10_000 {
            return;
        }
        let _ = h.values(k);
        for s in h.subkeys(k) {
            walk(h, &s, depth + 1, seen);
        }
    }
    let good = sample();
    for cut in (BASE..good.len()).step_by(61) {
        if let Ok(h) = open(good[..cut].to_vec()) {
            if let Some(r) = h.root() {
                walk(&h, &r, 0, &mut 0);
            }
        }
    }
    let mut x = 0x9E37_79B9u32;
    for _ in 0..300 {
        let mut bad = good.clone();
        for _ in 0..8 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = BASE + (x as usize % (bad.len() - BASE));
            bad[i] = (x >> 24) as u8;
        }
        if let Ok(h) = open(bad) {
            if let Some(r) = h.root() {
                walk(&h, &r, 0, &mut 0);
            }
        }
    }
}

/// `FORENSICS_WINDOWS_E01`: the hives of a real Windows image read to the
/// end, and say something (printed with `--nocapture`).
#[test]
#[ignore]
fn real_hives_read() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(path) = std::env::var("FORENSICS_WINDOWS_E01") else {
        return;
    };
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = registry.mount(view) else {
            continue;
        };
        let mut hives: Vec<String> = [
            "/Windows/System32/config/SYSTEM",
            "/Windows/System32/config/SOFTWARE",
            "/Windows/System32/config/SAM",
            "/Windows/AppCompat/Programs/Amcache.hve",
        ]
        .map(String::from)
        .into();
        for user in fs.read_dir("/Users").unwrap_or_default() {
            for hive in ["NTUSER.DAT", "AppData/Local/Microsoft/Windows/UsrClass.dat"] {
                hives.push(format!("/Users/{}/{hive}", user.name));
            }
        }
        for hive in &hives {
            let Ok(src) = fs.open_file(hive) else {
                continue;
            };
            let log_files: Vec<Arc<dyn DataSource>> = [".LOG1", ".LOG2", ".LOG"]
                .iter()
                .filter_map(|ext| fs.open_file(&format!("{hive}{ext}")).ok())
                .map(Arc::from)
                .collect();
            let log_refs: Vec<&dyn DataSource> = log_files.iter().map(|l| l.as_ref()).collect();
            let t = std::time::Instant::now();
            let h = Hive::open_with_logs(&*Arc::<dyn DataSource>::from(src), &log_refs).unwrap();
            let (mut keys, mut values) = (0usize, 0usize);
            let mut stack = vec![h.root().unwrap()];
            while let Some(k) = stack.pop() {
                keys += 1;
                values += h.values(&k).len();
                stack.extend(h.subkeys(&k));
            }
            println!(
                "{hive}: {keys} keys, {values} values, dirty={}, logs={}, recovery={:?}, written {:?}, name {:?}, {:?}",
                h.dirty,
                log_files.len(),
                h.recovery,
                h.last_written,
                h.name,
                t.elapsed()
            );
        }
    }
}

/// `FORENSICS_HIVE_DUMP=<a hive>` (an application's `settings.dat`, any hive): every key and value, printed
/// with `--nocapture`, to see what a hive holds while a reader is written.
#[test]
#[ignore]
fn dump_a_hive() {
    let Ok(path) = std::env::var("FORENSICS_HIVE_DUMP") else {
        return;
    };
    let src =
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap();
    let hive = Hive::open(&src).unwrap();
    fn walk(hive: &Hive, key: &Key, path: String, depth: usize) {
        if depth > 32 {
            return;
        }
        for v in hive.values(key) {
            println!(
                "{path}\\{} [{}] = {}",
                v.name,
                v.kind,
                v.display().chars().take(300).collect::<String>()
            );
        }
        for k in hive.subkeys(key) {
            walk(hive, &k, format!("{path}\\{}", k.name), depth + 1);
        }
    }
    let root = hive.root().unwrap();
    walk(&hive, &root, String::new(), 0);
}

/// Frees the cell at `off` of a built hive file, as Windows does: its size
/// turns positive, its bytes stay.
fn free(f: &mut [u8], off: u32) {
    let at = BASE + off as usize;
    let size = i32::from_le_bytes(f[at..at + 4].try_into().unwrap());
    f[at..at + 4].copy_from_slice(&size.abs().to_le_bytes());
}

/// A field of the record in the cell at `off`.
fn field(f: &[u8], off: u32, at: usize) -> u32 {
    let at = BASE + off as usize + 4 + at;
    u32::from_le_bytes(f[at..at + 4].try_into().unwrap())
}

fn set_field(f: &mut [u8], off: u32, at: usize, v: u32) {
    let at = BASE + off as usize + 4 + at;
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn deleted_keys_and_values_come_back_from_the_free_cells() {
    let mut b = Bins::new();
    let secret = b.vk("Secret", 1, &utf16z("abc def"));
    let n = b.vk("N", 4, &5u32.to_le_bytes());
    let gone = b.nk("Gone", &[], &[secret, n], 1_700_000_400);
    let deeper = b.nk("Deeper", &[], &[], 1_700_000_500);
    let lone = b.vk("Lone", 1, &utf16z("orphan text"));
    let reused = b.vk("Reused", 1, &utf16z("someone else's"));
    let earlier = b.nk("Live", &[], &[], 1_700_000_050);
    let stray = b.nk("Stray", &[], &[], 1_700_000_600);
    let live = b.nk("Live", &[], &[], 1_700_000_100);
    let root = b.nk("ROOT", &[live], &[], 1_700_000_300);
    let mut f = b.file(root, false);

    // `Gone` under `Live`, `Deeper` under `Gone`: deleted with all they own.
    set_field(&mut f, gone, 16, live);
    set_field(&mut f, deeper, 16, gone);
    let list = field(&f, gone, 40);
    let secret_data = field(&f, secret, 8);
    for off in [gone, list, secret, secret_data, n, deeper] {
        free(&mut f, off);
    }
    // `Lone`'s data and record, merged into one free cell: the record is
    // found inside it.
    let lone_data = field(&f, lone, 8);
    let merged = (lone - lone_data) as i32
        + i32::from_le_bytes(
            f[BASE + lone as usize..BASE + lone as usize + 4]
                .try_into()
                .unwrap(),
        )
        .abs();
    free(&mut f, lone);
    let at = BASE + lone_data as usize;
    f[at..at + 4].copy_from_slice(&merged.to_le_bytes());
    // `Reused`: its record freed, its data cell allocated again.
    free(&mut f, reused);
    // An earlier record of the live `Live`; a key whose parent is nowhere.
    set_field(&mut f, earlier, 16, root);
    free(&mut f, earlier);
    set_field(&mut f, stray, 16, 0x0BAD_0000);
    free(&mut f, stray);

    let h = open(f).unwrap();
    // The live tree is as it was.
    assert_eq!(h.subkeys(&h.root().unwrap()).len(), 1);
    assert!(h.key("Live\\Gone").is_none());

    let d = h.deleted();
    let keys: Vec<(&str, bool)> = d
        .keys
        .iter()
        .map(|k| (k.path.as_str(), k.earlier_record))
        .collect();
    assert_eq!(
        keys,
        [
            ("Live\\Gone", false),
            ("Live\\Gone\\Deeper", false),
            ("Live", true),
            ("?\\Stray", false),
        ]
    );
    let gone = &d.keys[0];
    assert_eq!(
        gone.key.last_written.as_deref(),
        Some("2023-11-14 22:20:00")
    );
    let values: Vec<(String, String, bool)> = gone
        .values
        .iter()
        .map(|v| (v.value.name.clone(), v.value.display(), v.data_lost))
        .collect();
    assert_eq!(
        values,
        [
            ("Secret".to_string(), "abc def".to_string(), false),
            ("N".to_string(), "5".to_string(), false),
        ]
    );
    let lone: Vec<(String, String, bool)> = d
        .values
        .iter()
        .map(|v| (v.value.name.clone(), v.value.display(), v.data_lost))
        .collect();
    assert_eq!(
        lone,
        [
            ("Lone".to_string(), "orphan text".to_string(), false),
            ("Reused".to_string(), String::new(), true),
        ]
    );
}

#[test]
fn damaged_free_space_never_panics() {
    let base = sample();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..400 {
        let mut f = base.clone();
        for _ in 0..64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let at = BASE + (seed as usize) % (f.len() - BASE);
            // Free cells and plant records at random.
            f[at] = match seed >> 60 {
                0 => b'n',
                1 => b'k',
                2 => b'v',
                _ => (seed >> 8) as u8,
            };
        }
        if let Ok(h) = open(f) {
            let _ = h.deleted();
        }
    }
}
