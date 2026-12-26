use super::*;

/// NAL units of an Annex B stream (start-code separated).
fn annex_b(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(k, &s)| {
            let mut end = starts.get(k + 1).map_or(data.len(), |&n| n - 3);
            while end > s && data[end - 1] == 0 {
                end -= 1;
            }
            &data[s..end]
        })
        .collect()
}

/// The planes as the reference file stores them (8 bits: bytes; more:
/// 16-bit little-endian).
fn raw(yuv: &Yuv) -> Vec<u8> {
    let wide = yuv.bit_depth > 8;
    yuv.planes
        .iter()
        .flatten()
        .flat_map(|&s| {
            if wide {
                s.to_le_bytes().to_vec()
            } else {
                vec![s as u8]
            }
        })
        .collect()
}

/// Where `got` first differs from `want`: plane, x, y.
fn first_difference(yuv: &Yuv, got: &[u8], want: &[u8]) -> Option<String> {
    let k = got.iter().zip(want).position(|(a, b)| a != b)?;
    let bytes = if yuv.bit_depth > 8 { 2 } else { 1 };
    let mut s = k / bytes;
    let (w, h) = (yuv.width as usize, yuv.height as usize);
    let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
    let count = got.iter().zip(want).filter(|(a, b)| a != b).count();
    for (plane, (pw, ph)) in [(0, (w, h)), (1, (cw, ch)), (2, (cw, ch))] {
        if s < pw * ph {
            return Some(format!(
                "plane {plane} x {} y {}: got {} want {} ({count} bytes differ)",
                s % pw,
                s / pw,
                got[k],
                want[k]
            ));
        }
        s -= pw * ph;
    }
    Some("past the planes".into())
}

/// Every `*.hevc` of `FORENSICS_HEVC_DIR` decoded and compared with its
/// `*.yuv` (ffmpeg's decode): `cargo test -p forensics-core hevc_matches_ffmpeg -- --ignored --nocapture`.
#[test]
#[ignore]
fn hevc_matches_ffmpeg() {
    let Ok(dir) = std::env::var("FORENSICS_HEVC_DIR") else {
        return;
    };
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "hevc"))
        .collect();
    names.sort();
    let mut failed = 0;
    for path in names {
        let data = std::fs::read(&path).unwrap();
        let want = std::fs::read(path.with_extension("yuv")).unwrap();
        let nals = annex_b(&data);
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let started = std::time::Instant::now();
        match decode(&nals) {
            Ok(yuv) => {
                let got = raw(&yuv);
                match first_difference(&yuv, &got, &want) {
                    None if got.len() == want.len() => {
                        println!(
                            "OK   {name} {}x{} {} ms",
                            yuv.width,
                            yuv.height,
                            started.elapsed().as_millis()
                        )
                    }
                    None => {
                        failed += 1;
                        println!("SIZE {name}: {} bytes, want {}", got.len(), want.len());
                    }
                    Some(d) => {
                        failed += 1;
                        println!("DIFF {name}: {d}");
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

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/testdata/hevc/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn md5_hex(bytes: &[u8]) -> String {
    use md5::{Digest, Md5};
    Md5::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// x265 streams (WPP, Main 10, transform skip, deblocking + SAO + adaptive
/// QP) decode exactly as ffmpeg does (`testdata/hevc/NOTICE.md`).
#[test]
fn x265_streams_decode_exactly() {
    for name in ["p1_wpp", "p1_10bit", "p1_tskip", "p2_default"] {
        let data = fixture(&format!("{name}.hevc"));
        let yuv = decode(&annex_b(&data)).unwrap();
        let want = String::from_utf8(fixture(&format!("{name}.yuv.md5"))).unwrap();
        assert_eq!(md5_hex(&raw(&yuv)), want.trim(), "{name}");
    }
}

/// Damage anywhere in a real stream: an error or a picture, never a panic
/// and never a hang (called directly, not through the viewer's guard).
#[test]
fn damaged_streams_never_panic() {
    let data = fixture("p2_default.hevc");
    let mut seed = 0x2545_F491_4F6C_DD1D_u64;
    for round in 0..200 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let r = seed as usize;
        let mut damaged = data.clone();
        match round % 3 {
            0 => damaged.truncate(r % data.len()),
            1 => {
                for k in 0..1 + r % 8 {
                    let at = (r >> (k * 3)) % damaged.len();
                    damaged[at] ^= (r >> k) as u8 | 1;
                }
            }
            _ => {
                let at = 40 + r % (damaged.len() - 40);
                damaged[at..]
                    .iter_mut()
                    .for_each(|b| *b = b.wrapping_mul(31));
            }
        }
        let _ = decode(&annex_b(&damaged));
    }
}
