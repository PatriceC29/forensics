//! A PostScript interpreter written here (no platform or Ghostscript):
//! what EPS files and pre-PDF Illustrator files (`.ai` up to version 8,
//! PostScript with Illustrator's own procedure sets) are drawn with.
//! Level 2 for the most part -- objects and the scanner (`object`,
//! `scan`), the interpreter and its operators (`interp`, `filter`),
//! graphics (`graphics`) and fonts (`font`) -- on the same `tiny-skia`
//! rasterizer as the PDF renderer. The page is the file's bounding box
//! (`%%BoundingBox`), drawn on white up to the first `showpage`.

mod ai;
mod filter;
mod font;
mod graphics;
mod interp;
mod object;
mod scan;

use std::rc::Rc;

use ::image::{DynamicImage, RgbaImage};
use resvg::tiny_skia::{Color, Pixmap, Transform};

use crate::error::ForensicsError;
use graphics::Graphics;
use interp::{Ctl, Interp};
use object::PsFile;

/// The rendering's longest side, in pixels.
const TARGET_SIDE: f32 = 2048.0;
/// The interpreter's stack (deep procedure nesting recurses).
const STACK_SIZE: usize = 256 * 1024 * 1024;

fn err(what: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("PostScript : {what}"))
}

pub(crate) struct Rendered {
    pub image: DynamicImage,
    pub partial: bool,
    pub missing_fonts: bool,
    pub substituted_fonts: bool,
    /// The PostScript error that ended the program early, if any.
    pub error: Option<&'static str>,
    /// Nothing was drawn (the page is still white).
    pub blank: bool,
    /// Pages of the document (`%%Pages:`; an EPS has one).
    pub pages: u32,
}

/// The PostScript part of a file (a DOS EPS binary header skipped).
fn program(data: &[u8]) -> &[u8] {
    if data.starts_with(&[0xC5, 0xD0, 0xD3, 0xC6]) && data.len() >= 12 {
        let at = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
        let len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
        if let Some(p) = data.get(at..at.saturating_add(len).min(data.len())) {
            return p;
        }
    }
    data
}

/// The page box: `%%HiResBoundingBox` or `%%BoundingBox` (in the header,
/// or the trailer when deferred with `(atend)`); a letter page otherwise.
fn bounding_box(ps: &[u8]) -> [f32; 4] {
    let text = String::from_utf8_lossy(&ps[..ps.len().min(4 * 1024 * 1024)]);
    let find = |key: &str| -> Option<[f32; 4]> {
        text.lines()
            .filter_map(|l| l.strip_prefix(key))
            .find_map(|rest| {
                let v: Vec<f32> = rest
                    .split_whitespace()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                (v.len() >= 4 && v[2] > v[0] && v[3] > v[1]).then(|| [v[0], v[1], v[2], v[3]])
            })
    };
    find("%%HiResBoundingBox:")
        .or_else(|| find("%%BoundingBox:"))
        .unwrap_or([0.0, 0.0, 612.0, 792.0])
}

/// Draws PostScript `data` (up to its first page).
/// The page count a DSC header states (`%%Pages: n`), at least 1; an EPS
/// is one page by definition.
fn page_count(ps: &[u8]) -> u32 {
    let head = String::from_utf8_lossy(&ps[..ps.len().min(64 * 1024)]);
    if head.lines().next().is_some_and(|l| l.contains("EPSF")) {
        return 1;
    }
    head.lines()
        .find_map(|l| l.strip_prefix("%%Pages:"))
        .and_then(|v| v.split_whitespace().next()?.parse::<u32>().ok())
        .unwrap_or(1)
        .clamp(1, 100_000)
}

/// Draws page `page` (from 0) of PostScript `data`.
pub(crate) fn render(data: &[u8], page: u32) -> Result<Rendered, ForensicsError> {
    let ps = program(data).to_vec();
    // Run on a thread of its own: a deeply recursive program needs more
    // stack than the caller's (and the objects never leave it).
    let handle = std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(move || run(ps, page))
        .map_err(|e| err(&e.to_string()))?;
    handle.join().map_err(|_| err("interpréteur interrompu"))?
}

fn run(ps: Vec<u8>, page: u32) -> Result<Rendered, ForensicsError> {
    let bbox = bounding_box(&ps);
    let pages = page_count(&ps);
    let (pw, ph) = (bbox[2] - bbox[0], bbox[3] - bbox[1]);
    let scale = (TARGET_SIDE / pw.max(ph)).clamp(0.01, 16.0);
    let (w, h) = (
        (pw * scale).round().max(1.0) as u32,
        (ph * scale).round().max(1.0) as u32,
    );
    let mut pixmap = Pixmap::new(w, h).ok_or_else(|| err("page trop grande"))?;
    pixmap.fill(Color::WHITE);
    let base = Transform::from_row(scale, 0.0, 0.0, -scale, -bbox[0] * scale, bbox[3] * scale);
    let mut it = Interp::new(Graphics::new(pixmap, base));
    it.target_page = page.min(pages - 1) as usize;
    let r = match ai::script(&ps) {
        // A native Illustrator file: its script, with the operators.
        Some(script) => {
            it.lenient = true;
            let ops = it.run_file(PsFile::new(Rc::new(ai::OPERATORS.as_bytes().to_vec()), 0));
            debug_assert!(ops.is_ok(), "{ops:?}");
            it.run_file(PsFile::new(Rc::new(script.to_vec()), 0))
        }
        None => it.run_file(PsFile::new(Rc::new(ps), 0)),
    };
    let mut partial = it.partial;
    let error = match r {
        Ok(()) | Err(Ctl::Page | Ctl::Quit) => None,
        Err(Ctl::Error(e)) => Some(e),
        Err(Ctl::Exit) => Some("invalidexit"),
        Err(Ctl::Stop) => Some("stop"),
        Err(Ctl::Limit) => Some("limitcheck"),
    };
    partial |= error.is_some();
    let blank =
        it.g.pixmap
            .pixels()
            .iter()
            .all(|p| p.red() == 255 && p.green() == 255 && p.blue() == 255);
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    for p in it.g.pixmap.pixels() {
        let c = p.demultiply();
        rgba.extend_from_slice(&[c.red(), c.green(), c.blue(), c.alpha()]);
    }
    let image = RgbaImage::from_raw(w, h, rgba).ok_or_else(|| err("rendu"))?;
    Ok(Rendered {
        image: DynamicImage::ImageRgba8(image),
        partial,
        missing_fonts: it.missing_fonts,
        substituted_fonts: it.substituted_fonts,
        error,
        blank,
        pages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Renders every EPS/PS/AI of `FORENSICS_PS_DIR` into
    /// `FORENSICS_PS_OUT` (`<name>.png`).
    #[test]
    #[ignore]
    fn ps_probe() {
        let (Ok(dir), Ok(out)) = (
            std::env::var("FORENSICS_PS_DIR"),
            std::env::var("FORENSICS_PS_OUT"),
        ) else {
            return;
        };
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "eps" | "ps" | "ai" | "epsf") {
                continue;
            }
            let name = p.file_stem().unwrap().to_string_lossy().into_owned();
            let data = std::fs::read(&p).unwrap();
            if data.starts_with(b"%PDF") {
                continue;
            }
            let t = std::time::Instant::now();
            match render(&data, 0) {
                Ok(r) => {
                    r.image
                        .to_rgba8()
                        .save(format!("{out}/{name}.png"))
                        .unwrap();
                    println!(
                        "OK   {name} partial={} fonts={} error={:?} {} ms",
                        r.partial,
                        r.missing_fonts,
                        r.error,
                        t.elapsed().as_millis()
                    );
                }
                Err(e) => println!("ERR  {name}: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod ai_tests {
    use super::*;

    /// A native Illustrator 8 file (procedure sets named, not included):
    /// drawn through the emulated operators.
    #[test]
    fn a_native_illustrator_file_is_drawn() {
        let ai = b"%!PS-Adobe-3.0
%%Creator: Adobe Illustrator(R) 8.0
%%BoundingBox: 0 0 200 200
%AI5_FileFormat 4.0
%%EndComments
%%BeginProlog
%%IncludeResource: procset Adobe_Illustrator_AI5 1.3 0
%%EndProlog
%%BeginSetup
Adobe_level2_AI5 /initialize get exec
%%EndSetup
%AI5_BeginLayer
1 1 1 1 0 0 0 79 128 255 Lb
(Layer 1) Ln
0 A
0 R
0 1 1 0 k
0 XR
10 10 m
90 10 L
90 90 L
10 90 L
f
1 D
*u
0 0 1 Xa
110 10 m 190 10 L 190 90 L 110 90 L f
130 30 m 170 30 L 170 70 L 130 70 L f
*U
0 D
q
10 110 m 50 110 L 50 190 L 10 190 L
h W n
0 g
0 0 0 0 0 0 Unknown
10 110 m 190 110 L 190 190 L 10 190 L f
Q
LB
%AI5_EndLayer--
%AI5_BeginLayer
0 1 1 1 0 0 0 79 128 255 Lb
(Hidden) Ln
0 1 0 Xa
0 0 m 200 0 L 200 200 L 0 200 L f
LB
%AI5_EndLayer--
%%Trailer
Adobe_Illustrator_AI5 /terminate get exec
%%EOF
";
        let r = render(ai, 0).unwrap();
        assert!(!r.partial, "{:?}", r.error);
        let img = r.image.to_rgba8();
        let s = img.width() as f32 / 200.0;
        let at = |x: f32, y: f32| img.get_pixel((x * s) as u32, ((200.0 - y) * s) as u32).0;
        // CMYK red-ish fill (magenta + yellow).
        let red = at(50.0, 50.0);
        assert!(red[0] > 200 && red[1] < 80 && red[2] < 80, "{red:?}");
        // Compound path, even-odd: blue ring, hole in the middle.
        assert_eq!(at(120.0, 20.0), [0, 0, 255, 255]);
        assert_eq!(at(150.0, 50.0), [255, 255, 255, 255]);
        // Clipping group: black inside the clip, white outside.
        assert_eq!(at(30.0, 150.0), [0, 0, 0, 255]);
        assert_eq!(at(120.0, 150.0), [255, 255, 255, 255]);
        // The hidden layer's green square isn't drawn.
        assert_eq!(at(195.0, 195.0), [255, 255, 255, 255]);
    }
}

#[cfg(test)]
mod fuzz {
    use super::*;

    fn mutate(data: &[u8], round: usize, next: &mut impl FnMut() -> usize) -> Vec<u8> {
        let mut d = data.to_vec();
        match round % 3 {
            0 => d.truncate(next() % data.len()),
            1 => {
                for _ in 0..1 + next() % 16 {
                    let at = next() % d.len();
                    d[at] = next() as u8;
                }
            }
            _ => {
                let at = next() % d.len();
                d[at..].fill(b'{');
            }
        }
        d
    }

    #[test]
    fn damaged_programs_never_panic() {
        let program = b"%!PS-Adobe-3.0 EPSF-3.0
%%BoundingBox: 0 0 100 100
/sq { newpath 0 0 moveto 10 0 rlineto 0 10 rlineto -10 0 rlineto closepath } bind def
/F { /Font findfont 12 scalefont setfont } def
gsave 1 0 0 setrgbcolor 10 10 translate sq fill grestore
0 1 9 { dup 10 mul 50 moveto 5 0 rlineto 2 setlinewidth stroke } for
50 50 20 0 360 arc closepath 0 0 1 setcmykcolor fill
[1 2 3] { pop } forall
<< /A 1 /B (x) >> begin A B pop pop end
8 8 8 [8 0 0 -8 0 8] {<00ff00ff00ff00ff>} image
F 10 80 moveto (Text) show
{ 1 0 div } stopped pop
showpage
";
        let mut seed = 0x00C0_FFEE_u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        assert!(render(program, 0).is_ok());
        for round in 0..150 {
            let d = mutate(program, round, &mut next);
            let _ = render(&d, 0);
        }
    }

    /// The same on real files (`FORENSICS_PS_DIR`).
    #[test]
    #[ignore]
    fn damaged_real_programs_never_panic() {
        let Ok(dir) = std::env::var("FORENSICS_PS_DIR") else {
            return;
        };
        let mut seed = 0x77_u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        for p in std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()) {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "eps" | "ps" | "ai") {
                continue;
            }
            let data = std::fs::read(&p).unwrap();
            if data.starts_with(b"%PDF") || data.is_empty() {
                continue;
            }
            for round in 0..12 {
                let d = mutate(&data, round, &mut next);
                let _ = render(&d, 0);
            }
            println!("{} ok", p.display());
        }
    }
}

#[cfg(test)]
mod limits {
    use super::*;

    /// Programs that never end or keep allocating are stopped.
    #[test]
    fn runaway_programs_end() {
        for p in [
            &b"{ 16000000 string } loop"[..],
            b"{ } loop",
            b"/f { f } def f",
            b"{ 1 1 1 1 1 1 1 1 } loop",
        ] {
            let t = std::time::Instant::now();
            let r = render(p, 0).unwrap();
            assert!(r.partial, "{:?}", std::str::from_utf8(p));
            assert!(t.elapsed().as_secs() < 30);
        }
    }
}

#[cfg(test)]
mod pages {
    use super::*;

    #[test]
    fn a_page_of_a_document_is_drawn() {
        let doc = b"%!PS-Adobe-3.0\n%%Pages: 3\n%%BoundingBox: 0 0 10 10\n%%EndComments\n1 0 0 setrgbcolor 0 0 10 10 rectfill showpage\n0 1 0 setrgbcolor 0 0 10 10 rectfill showpage\n0 0 1 setrgbcolor 0 0 10 10 rectfill showpage\n";
        for (i, want) in [[255, 0, 0, 255], [0, 255, 0, 255], [0, 0, 255, 255]]
            .iter()
            .enumerate()
        {
            let r = render(doc, i as u32).unwrap();
            assert_eq!(r.pages, 3);
            let img = r.image.to_rgba8();
            assert_eq!(
                img.get_pixel(img.width() / 2, img.height() / 2).0,
                *want,
                "page {i}"
            );
        }
    }
}
