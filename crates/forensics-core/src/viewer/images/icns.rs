//! Apple icon files (`.icns`): a `icns` header, then elements (a four-letter
//! type, a big-endian length counting its 8-byte header, the data), each one a
//! picture of the icon in a size.
//!
//! - **PNG** elements (`ic07`..`ic14`, `icp4`..`icp6`, `sb24`...): the modern
//!   ones, decoded as any PNG. Some, in older files, are **JPEG 2000** (`ic08`,
//!   `ic09`: a `0000000C 6A502020` box): not decoded here, the next size is
//!   shown and the reader told.
//! - **`ARGB`** (`ic04` 16 x 16, `ic05` 32 x 32): the magic, then the four
//!   channels (alpha, red, green, blue) run-length coded.
//! - **The 24-bit pictures** (`is32` 16, `il32` 32, `ih32` 48, `it32` 128, the
//!   last behind four zero bytes): red, green, blue planes run-length coded,
//!   with their alpha in `s8mk`, `l8mk`, `h8mk`, `t8mk` (8 bits a pixel).
//! - The 1, 4 and 8-bit pictures of classic Mac OS (`ICN#`, `icl4`, `icl8`...)
//!   are not read.
//!
//! The largest picture that decodes is shown. The run-length coding: a byte
//! with its high bit set is `n - 125` copies (3 to 130) of the next byte,
//! otherwise `n + 1` literal bytes follow.

use ::image::{DynamicImage, RgbaImage};

use super::{recover, ViewerNote};
use crate::error::ForensicsError;

/// Elements read at most.
const MAX_ELEMENTS: usize = 4096;

fn err(msg: &str) -> ForensicsError {
    ForensicsError::Viewer(msg.to_string())
}

enum Kind {
    /// A PNG.
    Png,
    /// `ARGB`: four planes, alpha first.
    Argb,
    /// Three planes, with the element holding the alpha plane, if any.
    Rgb { mask: &'static [u8; 4], skip: usize },
}

/// What a type of element is, and the side of its picture.
fn known(kind: &[u8]) -> Option<(u32, Kind)> {
    Some(match kind {
        b"icp4" => (16, Kind::Png),
        b"icp5" => (32, Kind::Png),
        b"icp6" => (64, Kind::Png),
        b"ic07" => (128, Kind::Png),
        b"ic08" => (256, Kind::Png),
        b"ic09" => (512, Kind::Png),
        b"ic10" => (1024, Kind::Png),
        b"ic11" => (32, Kind::Png),
        b"ic12" => (64, Kind::Png),
        b"ic13" => (256, Kind::Png),
        b"ic14" => (512, Kind::Png),
        b"sb24" | b"SB24" | b"icsB" | b"icsb" => (0, Kind::Png),
        b"ic04" => (16, Kind::Argb),
        b"ic05" => (32, Kind::Argb),
        b"is32" => (
            16,
            Kind::Rgb {
                mask: b"s8mk",
                skip: 0,
            },
        ),
        b"il32" => (
            32,
            Kind::Rgb {
                mask: b"l8mk",
                skip: 0,
            },
        ),
        b"ih32" => (
            48,
            Kind::Rgb {
                mask: b"h8mk",
                skip: 0,
            },
        ),
        b"it32" => (
            128,
            Kind::Rgb {
                mask: b"t8mk",
                skip: 4,
            },
        ),
        _ => return None,
    })
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
/// The signature box of a JPEG 2000 file, and a bare codestream's start.
const JP2: &[u8] = b"\0\0\0\x0cjP  ";

/// The elements of the file: `(type, data)`.
fn elements(bytes: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut out = Vec::new();
    let mut at = 8;
    while at + 8 <= bytes.len() && out.len() < MAX_ELEMENTS {
        let len = u32::from_be_bytes([bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]])
            as usize;
        if len < 8 {
            break;
        }
        // A cut file keeps what is there of its last element.
        let end = at.saturating_add(len).min(bytes.len());
        out.push((&bytes[at..at + 4], &bytes[at + 8..end]));
        at = end;
    }
    out
}

/// `planes` run-length coded planes of `pixels` bytes, one after the other.
fn unpack(data: &[u8], pixels: usize, planes: usize) -> Option<Vec<u8>> {
    let want = pixels * planes;
    let mut out = Vec::with_capacity(want);
    let mut i = 0;
    while out.len() < want {
        let control = *data.get(i)?;
        i += 1;
        if control & 0x80 != 0 {
            let value = *data.get(i)?;
            i += 1;
            let run = usize::from(control) - 125;
            out.extend(std::iter::repeat_n(value, run.min(want - out.len())));
        } else {
            let run = usize::from(control) + 1;
            let literal = data.get(i..i + run)?;
            i += run;
            out.extend_from_slice(&literal[..run.min(want - out.len())]);
        }
    }
    Some(out)
}

fn rgba(side: u32, planes: &[&[u8]], alpha: Option<&[u8]>) -> Option<DynamicImage> {
    let n = (side * side) as usize;
    let mut img = RgbaImage::new(side, side);
    for (i, p) in img.pixels_mut().enumerate().take(n) {
        p.0 = [
            planes[0][i],
            planes[1][i],
            planes[2][i],
            alpha.and_then(|a| a.get(i)).copied().unwrap_or(255),
        ];
    }
    Some(DynamicImage::ImageRgba8(img))
}

/// The picture of one element.
fn picture(
    side: u32,
    kind: &Kind,
    data: &[u8],
    all: &[(&[u8], &[u8])],
) -> Result<DynamicImage, ForensicsError> {
    match kind {
        Kind::Png => recover::png(data).map(|(img, _, _)| img),
        Kind::Argb => {
            let body = data
                .strip_prefix(b"ARGB")
                .ok_or_else(|| err("ARGB absent"))?;
            let n = (side * side) as usize;
            let planes = unpack(body, n, 4).ok_or_else(|| err("pixels ARGB illisibles"))?;
            rgba(
                side,
                &[&planes[n..2 * n], &planes[2 * n..3 * n], &planes[3 * n..]],
                Some(&planes[..n]),
            )
            .ok_or_else(|| err("image ARGB incohérente"))
        }
        Kind::Rgb { mask, skip } => {
            let body = data.get(*skip..).ok_or_else(|| err("élément trop court"))?;
            let n = (side * side) as usize;
            let planes = unpack(body, n, 3).ok_or_else(|| err("pixels illisibles"))?;
            let alpha = all
                .iter()
                .find(|(t, _)| *t == &mask[..])
                .map(|(_, d)| *d)
                .filter(|d| d.len() >= n);
            rgba(
                side,
                &[&planes[..n], &planes[n..2 * n], &planes[2 * n..]],
                alpha,
            )
            .ok_or_else(|| err("image incohérente"))
        }
    }
}

pub(super) fn decode(
    bytes: &[u8],
    notes: &mut Vec<ViewerNote>,
) -> Result<DynamicImage, ForensicsError> {
    let all = elements(bytes);
    // The pictures, the biggest first (a PNG before the other codings at the
    // same size: it is the one a recent file has).
    let mut candidates: Vec<(u32, bool, Kind, &[u8])> = Vec::new();
    let mut jpeg2000 = false;
    for (kind, data) in &all {
        let Some((side, k)) = known(kind) else {
            continue;
        };
        if data.starts_with(JP2) || data.starts_with(b"\xFF\x4F\xFF\x51") {
            jpeg2000 = true;
            continue;
        }
        let is_png = data.starts_with(PNG);
        match (is_png, k) {
            (true, _) => candidates.push((side, true, Kind::Png, data)),
            (false, Kind::Png) => {}
            (false, k) => candidates.push((side, false, k, data)),
        }
    }
    candidates.sort_by_key(|(side, png, ..)| std::cmp::Reverse((*side, *png)));
    let count = candidates.len();
    for (i, (side, _, kind, data)) in candidates.into_iter().enumerate() {
        if let Ok(img) = picture(side, &kind, data, &all) {
            if count > 1 {
                notes.push(ViewerNote::OneOfSeveral {
                    count: count as u32,
                });
            }
            // A bigger size was in JPEG 2000, or did not decode.
            if jpeg2000 || i > 0 {
                notes.push(ViewerNote::LargerSizesNotDecoded);
            }
            return Ok(img);
        }
    }
    Err(err(if jpeg2000 {
        "icône en JPEG 2000 uniquement : non décodé"
    } else {
        "aucune image décodable dans l'icône"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn element(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut e = kind.to_vec();
        e.extend(((data.len() + 8) as u32).to_be_bytes());
        e.extend(data);
        e
    }

    fn file(elements: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = elements.concat();
        let mut f = b"icns".to_vec();
        f.extend(((body.len() + 8) as u32).to_be_bytes());
        f.extend(body);
        f
    }

    /// `data` as the format codes it: runs of three or more, else literals.
    fn pack(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < data.len() {
            let run = data[i..]
                .iter()
                .take(130)
                .take_while(|b| **b == data[i])
                .count();
            if run >= 3 {
                out.push((run + 125) as u8);
                out.push(data[i]);
                i += run;
            } else {
                let n = data[i..].len().min(2);
                out.push((n - 1) as u8);
                out.extend(&data[i..i + n]);
                i += n;
            }
        }
        out
    }

    fn png(side: u32, rgba: [u8; 4]) -> Vec<u8> {
        let img = RgbaImage::from_pixel(side, side, ::image::Rgba(rgba));
        let mut out = std::io::Cursor::new(Vec::new());
        img.write_to(&mut out, ::image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn the_largest_picture_is_shown_and_the_reader_told_of_the_others() {
        let f = file(&[
            element(b"ic11", &png(32, [1, 2, 3, 255])),
            element(b"ic07", &png(128, [9, 8, 7, 255])),
            element(b"ic12", &png(64, [4, 5, 6, 255])),
        ]);
        let mut notes = Vec::new();
        let img = decode(&f, &mut notes).unwrap();
        assert_eq!(::image::GenericImageView::dimensions(&img), (128, 128));
        assert_eq!(notes, [ViewerNote::OneOfSeveral { count: 3 }]);
    }

    #[test]
    fn a_run_length_coded_picture_with_its_mask_is_read() {
        // 16 x 16: red on the left half, blue on the right, transparent on the
        // first row.
        let n = 256;
        let red: Vec<u8> = (0..n).map(|i| if i % 16 < 8 { 200 } else { 0 }).collect();
        let green = vec![0u8; n];
        let blue: Vec<u8> = (0..n).map(|i| if i % 16 < 8 { 0 } else { 100 }).collect();
        let mask: Vec<u8> = (0..n).map(|i| if i < 16 { 0 } else { 255 }).collect();
        let planes = [pack(&red), pack(&green), pack(&blue)].concat();
        let f = file(&[element(b"is32", &planes), element(b"s8mk", &mask)]);
        let mut notes = Vec::new();
        let img = decode(&f, &mut notes).unwrap().to_rgba8();
        assert_eq!(img.dimensions(), (16, 16));
        assert_eq!(img.get_pixel(0, 5).0, [200, 0, 0, 255]);
        assert_eq!(img.get_pixel(12, 5).0, [0, 0, 100, 255]);
        assert_eq!(img.get_pixel(3, 0).0[3], 0);
        assert!(notes.is_empty());
    }

    #[test]
    fn an_argb_picture_is_read_alpha_first() {
        let n = 256;
        let planes = [
            pack(&vec![128u8; n]),
            pack(&vec![10u8; n]),
            pack(&vec![20u8; n]),
            pack(&vec![30u8; n]),
        ]
        .concat();
        let mut data = b"ARGB".to_vec();
        data.extend(planes);
        let img = decode(&file(&[element(b"ic04", &data)]), &mut Vec::new())
            .unwrap()
            .to_rgba8();
        assert_eq!(img.get_pixel(7, 7).0, [10, 20, 30, 128]);
    }

    #[test]
    fn a_jpeg_2000_size_gives_way_to_the_next_and_says_so() {
        let f = file(&[
            element(b"ic09", b"\0\0\0\x0cjP  \r\n\x87\n and the rest"),
            element(b"ic07", &png(128, [1, 1, 1, 255])),
        ]);
        let mut notes = Vec::new();
        let img = decode(&f, &mut notes).unwrap();
        assert_eq!(::image::GenericImageView::dimensions(&img).0, 128);
        assert!(notes.contains(&ViewerNote::LargerSizesNotDecoded));
        // Nothing else to show: an error that says why.
        let only = file(&[element(b"ic09", b"\0\0\0\x0cjP  \r\n\x87\n")]);
        let e = decode(&only, &mut Vec::new()).unwrap_err().to_string();
        assert!(e.contains("JPEG 2000"), "{e}");
    }

    #[test]
    fn damaged_icons_never_panic() {
        let n = 256;
        let rgb = [
            pack(&vec![5u8; n]),
            pack(&vec![6u8; n]),
            pack(&vec![7u8; n]),
        ]
        .concat();
        let f = file(&[
            element(b"is32", &rgb),
            element(b"s8mk", &vec![255u8; n]),
            element(b"ic11", &png(32, [1, 2, 3, 255])),
        ]);
        let mut x = 0x9e37_79b9u32;
        for _ in 0..2000 {
            let mut g = f.clone();
            for _ in 0..3 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let at = x as usize % g.len();
                g[at] = (x >> 8) as u8;
            }
            if x.is_multiple_of(5) {
                g.truncate(x as usize % g.len());
            }
            let _ = decode(&g, &mut Vec::new());
        }
    }

    /// Every `.icns` of a folder (`FORENSICS_ICNS_DIR`), counted by what they hold
    /// and what shows.
    #[test]
    #[ignore]
    fn real_icns_files_show() {
        let Ok(dir) = std::env::var("FORENSICS_ICNS_DIR") else {
            return;
        };
        let (mut ok, mut failed, mut notes_seen) = (0, 0, 0);
        let mut stack = vec![std::path::PathBuf::from(dir)];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "icns") {
                    let Ok(bytes) = std::fs::read(&p) else {
                        continue;
                    };
                    let mut notes = Vec::new();
                    match decode(&bytes, &mut notes) {
                        Ok(img) => {
                            ok += 1;
                            // `FORENSICS_ICNS_OUT`: a folder to keep the first few shown.
                            if let (Ok(out), true) = (std::env::var("FORENSICS_ICNS_OUT"), ok <= 12)
                            {
                                let name = p.file_stem().unwrap().to_string_lossy().into_owned();
                                let _ = img.save(format!("{out}/{ok:02}-{name}.png"));
                            }
                        }
                        Err(e) => {
                            failed += 1;
                            eprintln!("{}: {e}", p.display());
                        }
                    }
                    notes_seen += notes
                        .iter()
                        .filter(|n| **n == ViewerNote::LargerSizesNotDecoded)
                        .count();
                }
            }
        }
        eprintln!("{ok} shown, {failed} not, {notes_seen} with a larger size left out");
    }
}
