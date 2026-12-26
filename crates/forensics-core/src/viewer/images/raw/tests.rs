use super::*;

/// A 16-bit binary PGM (LibRaw's `unprocessed_raw` output): width,
/// height, samples.
fn read_pgm(bytes: &[u8]) -> (usize, usize, Vec<u16>) {
    let mut fields = Vec::new();
    let mut at = 0;
    while fields.len() < 4 {
        while bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        let start = at;
        while !bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        fields.push(String::from_utf8_lossy(&bytes[start..at]).into_owned());
    }
    at += 1;
    let (w, h): (usize, usize) = (fields[1].parse().unwrap(), fields[2].parse().unwrap());
    let data = bytes[at..]
        .chunks_exact(2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .collect();
    (w, h, data)
}

/// Every RAW of `FORENSICS_RAW_DIR` decoded and compared with LibRaw's
/// unpacked sensor data (`rawref/<file>.pgm`, from `unprocessed_raw`):
/// `cargo test -p forensics-core raw_matches_libraw -- --ignored --nocapture`.
#[test]
#[ignore]
fn raw_matches_libraw() {
    let Ok(dir) = std::env::var("FORENSICS_RAW_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    names.sort();
    let mut failed = 0;
    for path in names {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let Ok(reference) = std::fs::read(dir.join("rawref").join(format!("{name}.pgm"))) else {
            continue;
        };
        let bytes = std::fs::read(&path).unwrap();
        let started = std::time::Instant::now();
        match decode(&bytes, &name) {
            Ok(s) => {
                let ms = started.elapsed().as_millis();
                let (w, h, want) = read_pgm(&reference);
                if (s.width, s.height) != (w, h) {
                    failed += 1;
                    println!("SIZE {name}: {}x{}, want {w}x{h}", s.width, s.height);
                    continue;
                }
                match s.data.iter().zip(&want).position(|(a, b)| a != b) {
                    None => println!("OK   {name} {w}x{h} crop {:?} {ms} ms", s.crop),
                    Some(i) => {
                        failed += 1;
                        let count = s.data.iter().zip(&want).filter(|(a, b)| a != b).count();
                        println!(
                            "DIFF {name}: first at x {} y {}: got {} want {} ({count} differ)",
                            i % w,
                            i / w,
                            s.data[i],
                            want[i]
                        );
                    }
                }
            }
            Err(e) => {
                failed += 1;
                println!("ERR  {name}: {e}");
            }
        }
    }
    assert_eq!(failed, 0);
}

/// Develops every RAW of `FORENSICS_RAW_DIR` and writes, for a visual
/// check, a reduced side-by-side of it and of `ref/<name>.png` (the
/// platform's rendering) to `FORENSICS_RAW_OUT`.
#[test]
#[ignore]
fn raw_develop_probe() {
    let (Ok(dir), Ok(out)) = (
        std::env::var("FORENSICS_RAW_DIR"),
        std::env::var("FORENSICS_RAW_OUT"),
    ) else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    names.sort();
    for path in names {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let Ok(s) = decode(&std::fs::read(&path).unwrap(), &name) else {
            continue;
        };
        let started = std::time::Instant::now();
        let (img, half) = develop(&s);
        println!(
            "{name}: {}x{} half {half} wb {:?} black {:?} white {} matrix {:?} {} ms",
            img.width(),
            img.height(),
            s.wb,
            s.black,
            s.white,
            s.matrix,
            started.elapsed().as_millis()
        );
        let ours = img.thumbnail(800, 800);
        let theirs = ::image::open(dir.join("ref").join(format!("{stem}.png")))
            .map(|i| i.thumbnail(800, 800));
        let mut both = ::image::RgbImage::new(1600, 800);
        ::image::imageops::replace(&mut both, &ours.to_rgb8(), 0, 0);
        if let Ok(t) = theirs {
            ::image::imageops::replace(&mut both, &t.to_rgb8(), 800, 0);
        }
        both.save(format!("{out}/{stem}.png")).unwrap();
    }
}

/// A minimal DNG: 16 x 8 CFA, RGGB, 16-bit uncompressed, black 64, white
/// 4095, neutral white balance, little-endian.
fn tiny_dng() -> Vec<u8> {
    let (w, h) = (16u32, 8u32);
    let mut pixels = Vec::new();
    for y in 0..h {
        for x in 0..w {
            pixels.extend_from_slice(&((64 + (x * 200 + y * 100)) as u16).to_le_bytes());
        }
    }
    // (tag, type, count, value-or-offset bytes)
    let mut entries: Vec<(u16, u16, u32, Vec<u8>)> = vec![
        (254, 4, 1, 0u32.to_le_bytes().to_vec()),
        (256, 4, 1, w.to_le_bytes().to_vec()),
        (257, 4, 1, h.to_le_bytes().to_vec()),
        (258, 3, 1, 16u32.to_le_bytes().to_vec()),
        (259, 3, 1, 1u32.to_le_bytes().to_vec()),
        (262, 3, 1, 32803u32.to_le_bytes().to_vec()),
        (273, 4, 1, vec![]), // patched: data offset
        (277, 3, 1, 1u32.to_le_bytes().to_vec()),
        (278, 4, 1, h.to_le_bytes().to_vec()),
        (279, 4, 1, (w * h * 2).to_le_bytes().to_vec()),
        (
            33421,
            3,
            2,
            [2u16.to_le_bytes(), 2u16.to_le_bytes()].concat(),
        ),
        (33422, 1, 4, vec![0, 1, 1, 2]),
        (50706, 1, 4, vec![1, 4, 0, 0]),
        (50714, 3, 1, 64u32.to_le_bytes().to_vec()),
        (50717, 3, 1, 4095u32.to_le_bytes().to_vec()),
    ];
    let ifd_at = 8u32;
    let ifd_len = 2 + entries.len() as u32 * 12 + 4;
    let data_at = ifd_at + ifd_len;
    entries[6].3 = data_at.to_le_bytes().to_vec();
    let mut f = b"II*\0".to_vec();
    f.extend_from_slice(&ifd_at.to_le_bytes());
    f.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (tag, typ, count, value) in &entries {
        f.extend_from_slice(&tag.to_le_bytes());
        f.extend_from_slice(&typ.to_le_bytes());
        f.extend_from_slice(&count.to_le_bytes());
        let mut v = value.clone();
        v.resize(4, 0);
        f.extend_from_slice(&v[..4]);
    }
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&pixels);
    f
}

#[test]
fn a_dng_is_decoded_and_developed() {
    let s = decode(&tiny_dng(), "x.dng").unwrap();
    assert_eq!((s.width, s.height), (16, 8));
    assert_eq!(s.cfa, Cfa::Bayer([0, 1, 1, 2]));
    assert_eq!(s.data[3 * 16 + 5], 64 + 5 * 200 + 3 * 100);
    assert_eq!((s.black, s.white), ([64.0; 3], 4095.0));
    let (img, half) = develop(&s);
    assert_eq!((img.width(), img.height(), half), (16, 8, false));
}

/// Damage anywhere in a RAW: an error or a picture, never a panic.
#[test]
fn damaged_raws_never_panic() {
    let dng = tiny_dng();
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
    for round in 0..400 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let r = seed as usize;
        let mut d = dng.clone();
        if round % 2 == 0 {
            d.truncate(r % dng.len());
        } else {
            for k in 0..1 + r % 6 {
                let at = (r >> (k * 5)) % d.len();
                d[at] ^= (r >> k) as u8 | 1;
            }
        }
        for name in [
            "x.dng", "x.cr2", "x.nef", "x.arw", "x.pef", "x.orf", "x.rw2", "x.raf",
        ] {
            if let Ok(s) = decode(&d, name) {
                let _ = develop(&s);
            }
        }
    }
}

/// Every RAW of `FORENSICS_RAW_DIR` damaged at random, through every
/// decoder: never a panic (`--ignored`, real files are too big for the
/// repository).
#[test]
#[ignore]
fn damaged_real_raws_never_panic() {
    let Ok(dir) = std::env::var("FORENSICS_RAW_DIR") else {
        return;
    };
    for path in std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
    {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let bytes = std::fs::read(&path).unwrap();
        let mut seed = bytes.len() as u64 | 1;
        for round in 0..6 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let r = seed as usize;
            let mut d = bytes.clone();
            if round % 2 == 0 {
                d.truncate(r % bytes.len());
            } else {
                for k in 0..64 {
                    let at = (r.rotate_left(k) ^ (k as usize * 7919)) % d.len();
                    d[at] ^= 0x5A;
                }
            }
            if let Ok(s) = decode(&d, &name) {
                let _ = develop(&s);
            }
            println!("{name} round {round}: ok");
        }
    }
}
