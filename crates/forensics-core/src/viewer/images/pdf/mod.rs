//! A PDF renderer written here (no platform or third-party PDF engine):
//! what an Illustrator file (`.ai`, PDF-compatible since Illustrator 9) is
//! drawn with. File structure (`document`, `object`, `filters`), content
//! streams (`render`), colors, functions, shadings, images, fonts (Type 1
//! decoded here, CFF/TrueType/OpenType outlines through `ttf-parser`);
//! rasterized by `tiny-skia`. The first page is drawn on white.

mod color;
mod crypt;
pub(super) use color::cmyk;
mod document;
mod embedded;
pub(crate) use embedded::parts as embedded_parts;
mod filters;
mod font;
mod function;
mod image;
mod object;
mod render;
mod shading;

use ::image::{DynamicImage, RgbaImage};
use resvg::tiny_skia::{Color, Pixmap, Transform};

use document::Doc;
use object::{Dict, Obj};
use render::Renderer;

use crate::error::ForensicsError;

/// The rendering's longest side, in pixels.
const TARGET_SIDE: f32 = 2048.0;
/// Page tree nodes visited at most looking for the first page.
const MAX_NODES: usize = 1000;

fn err(what: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("PDF : {what}"))
}

pub(crate) struct Rendered {
    pub image: DynamicImage,
    /// Damaged parts skipped or repaired.
    pub partial: bool,
    /// Text in fonts not embedded in the file wasn't drawn.
    pub missing_fonts: bool,
    /// Text in fonts not embedded in the file was drawn with stand-ins.
    pub substituted_fonts: bool,
    pub pages: u32,
}

/// Page `page` (from 0; the last one if beyond) of PDF `data`.
pub(crate) fn render(data: &[u8], page: u32) -> Result<Rendered, ForensicsError> {
    render_sized(data, page, TARGET_SIDE)
}

/// [`render`] with the longest side of the picture `side` pixels (the view
/// uses 2048; reading the text of a scanned page wants about 300 dots per inch).
pub(crate) fn render_sized(data: &[u8], page: u32, side: f32) -> Result<Rendered, ForensicsError> {
    let doc = Doc::open(data);
    if doc.locked {
        return Err(err(
            "fichier protégé par un mot de passe (l'ajouter aux secrets du cas)",
        ));
    }
    let catalog = doc.get_in(&doc.trailer, b"Root");
    let catalog = catalog
        .as_dict()
        .ok_or_else(|| err("catalogue introuvable"))?
        .clone();
    let pages = doc
        .pages_root(&catalog)
        .ok_or_else(|| err("arbre des pages introuvable"))?;
    let count = doc
        .get_in(&pages, b"Count")
        .as_int()
        .unwrap_or(1)
        .clamp(0, u32::MAX as i64) as u32;
    let wanted = page.min(count.saturating_sub(1));
    // A wrong /Count: the first page rather than nothing.
    let (page, inherited) = nth_page(&doc, pages.clone(), wanted)
        .or_else(|| nth_page(&doc, pages, 0))
        .ok_or_else(|| err("aucune page"))?;
    let attr = |k: &[u8]| {
        let v = doc.get_in(&page, k);
        if v == Obj::Null {
            inherited
                .iter()
                .rev()
                .find_map(|d| d.get(k).map(|o| doc.resolve(o)))
                .unwrap_or(Obj::Null)
        } else {
            v
        }
    };
    let rect = |o: &Obj| -> Option<[f32; 4]> {
        let v: Vec<f32> = o
            .as_array()?
            .iter()
            .map(|x| doc.resolve(x).as_f32().unwrap_or(0.0))
            .collect();
        (v.len() == 4).then(|| {
            [
                v[0].min(v[2]),
                v[1].min(v[3]),
                v[0].max(v[2]),
                v[1].max(v[3]),
            ]
        })
    };
    let media = rect(&attr(b"MediaBox")).unwrap_or([0.0, 0.0, 612.0, 792.0]);
    let bx = match rect(&attr(b"CropBox")) {
        Some(c) => [
            c[0].max(media[0]),
            c[1].max(media[1]),
            c[2].min(media[2]),
            c[3].min(media[3]),
        ],
        None => media,
    };
    let bx = if bx[2] - bx[0] < 1.0 || bx[3] - bx[1] < 1.0 {
        media
    } else {
        bx
    };
    let (pw, ph) = ((bx[2] - bx[0]).max(1.0), (bx[3] - bx[1]).max(1.0));
    let rotate = attr(b"Rotate").as_int().unwrap_or(0).rem_euclid(360) / 90 * 90;
    let (vw, vh) = if rotate % 180 == 90 {
        (ph, pw)
    } else {
        (pw, ph)
    };
    // Never below what fits `side`: a page of 10 000 000 points is drawn
    // small, not as a picture of 40 GB (the old floor of 0.01).
    let scale = (side / vw.max(vh)).min(16.0);
    if !scale.is_finite() || scale <= 0.0 {
        return Err(err("page aux dimensions invalides"));
    }
    let (w, h) = (
        (vw * scale).round().max(1.0) as u32,
        (vh * scale).round().max(1.0) as u32,
    );
    let mut pixmap = Pixmap::new(w, h).ok_or_else(|| err("page trop grande"))?;
    pixmap.fill(Color::WHITE);
    // Default space to device: the box's corner at the origin, y down,
    // then the page's rotation (clockwise).
    let base = Transform::from_row(scale, 0.0, 0.0, -scale, -bx[0] * scale, bx[3] * scale);
    let ctm = match rotate {
        90 => Transform::from_row(0.0, 1.0, -1.0, 0.0, w as f32, 0.0).pre_concat(base),
        180 => Transform::from_row(-1.0, 0.0, 0.0, -1.0, w as f32, h as f32).pre_concat(base),
        270 => Transform::from_row(0.0, -1.0, 1.0, 0.0, 0.0, h as f32).pre_concat(base),
        _ => base,
    };
    let hidden = hidden_groups(&doc, &catalog);
    let resources = attr(b"Resources").as_dict().cloned().unwrap_or_default();
    let mut content = Vec::new();
    let mut cut = false;
    let contents = doc.get_in(&page, b"Contents");
    let streams: Vec<Obj> = match &contents {
        Obj::Array(a) => a.iter().map(|o| doc.resolve(o)).collect(),
        o => vec![o.clone()],
    };
    // The page's streams end to end, within one budget: `/Contents` naming
    // one 32 MiB stream a thousand times is not 32 GiB in memory.
    const MAX_PAGE_CONTENT: usize = 256 << 20;
    for s in streams {
        if let Obj::Stream(s) = s {
            let (d, c) = filters::decode(&doc, &s).unwrap_or_default();
            cut |= c;
            if content.len() + d.len() > MAX_PAGE_CONTENT {
                cut = true;
                break;
            }
            content.extend_from_slice(&d);
            content.push(b'\n');
        }
    }
    let mut r = Renderer::new(&doc, pixmap, ctm, hidden);
    r.run(&content, &resources, 0);
    // Annotations with an appearance, as a viewer shows them.
    for a in doc.get_in(&page, b"Annots").as_array().unwrap_or_default() {
        let Some(a) = doc.resolve(a).as_dict().cloned() else {
            continue;
        };
        let flags = doc.get_in(&a, b"F").as_int().unwrap_or(0);
        if flags & (2 | 32) != 0 || doc.get_in(&a, b"Subtype").as_name() == Some(b"Popup") {
            continue;
        }
        let Some(rect) = rect(&doc.get_in(&a, b"Rect")) else {
            continue;
        };
        let normal = doc
            .dict_in(&a, b"AP")
            .map(|ap| doc.get_in(&ap, b"N"))
            .unwrap_or(Obj::Null);
        // Several appearances: the one of the current state.
        let stream = match normal {
            Obj::Stream(s) => Some(s),
            Obj::Dict(states) => doc
                .get_in(&a, b"AS")
                .as_name()
                .and_then(|n| states.get(n).map(|o| doc.resolve(o)))
                .and_then(|o| {
                    if let Obj::Stream(s) = o {
                        Some(s)
                    } else {
                        None
                    }
                }),
            _ => None,
        };
        if let Some(s) = stream {
            r.annotation(&s, rect);
        }
    }
    let partial = cut || r.partial || *doc.damaged.borrow();
    let missing_fonts = r.missing_fonts;
    let substituted_fonts = r.substituted_fonts;
    let pixmap = r.pixmap;
    // Premultiplied to straight RGBA (opaque on white anyway).
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    for p in pixmap.pixels() {
        let c = p.demultiply();
        rgba.extend_from_slice(&[c.red(), c.green(), c.blue(), c.alpha()]);
    }
    let image = RgbaImage::from_raw(w, h, rgba).ok_or_else(|| err("rendu"))?;
    Ok(Rendered {
        image: DynamicImage::ImageRgba8(image),
        partial,
        missing_fonts,
        substituted_fonts,
        pages: count,
    })
}

/// The text of the PDF `data`, page by page (a line break between pages), at
/// most `max_pages` pages and `max_bytes` bytes. What a viewer would copy:
/// the characters of each page's text, in the order the file draws them, with
/// a space at a gap and a line break at a new line (no layout analysis).
/// Invisible text (an OCR layer) is text. A PDF encrypted or without pages is
/// an error; one made of pictures gives no text (`scanned` says so).
pub(crate) struct ExtractedText {
    pub text: String,
    #[allow(dead_code)] // told by the tests and the probe
    pub pages: u32,
    /// The pages (from 0) that draw a picture and gave no text of their own:
    /// the ones a scan is read from.
    pub picture_pages: Vec<u32>,
    #[allow(dead_code)] // told by the probe
    pub partial: bool,
}

pub(crate) fn extract_text(
    data: &[u8],
    max_pages: u32,
    max_bytes: usize,
) -> Result<ExtractedText, ForensicsError> {
    extract_text_with(
        data,
        max_pages,
        max_bytes,
        &crate::crypto::document_passwords::get(),
    )
}

/// [`extract_text`] with the user `passwords` to try on an encrypted file.
fn extract_text_with(
    data: &[u8],
    max_pages: u32,
    max_bytes: usize,
    passwords: &[String],
) -> Result<ExtractedText, ForensicsError> {
    let doc = Doc::open_with(data, passwords);
    if doc.locked {
        return Err(err(
            "fichier protégé par un mot de passe (l'ajouter aux secrets du cas)",
        ));
    }
    let catalog = doc.get_in(&doc.trailer, b"Root");
    let catalog = catalog
        .as_dict()
        .ok_or_else(|| err("catalogue introuvable"))?
        .clone();
    let root = doc
        .pages_root(&catalog)
        .ok_or_else(|| err("arbre des pages introuvable"))?;
    let hidden = hidden_groups(&doc, &catalog);
    let mut r = Renderer::for_text(&doc, hidden).ok_or_else(|| err("lecture impossible"))?;
    let mut text = String::new();
    // The info dictionary: title, author, subject, keywords.
    if let Some(info) = doc.dict_in(&doc.trailer, b"Info") {
        for key in [&b"Title"[..], b"Author", b"Subject", b"Keywords"] {
            if let Some(s) = doc.get_in(&info, key).as_str() {
                let t = pdf_string(s);
                if !t.trim().is_empty() {
                    text.push_str(t.trim());
                    text.push('\n');
                }
            }
        }
    }
    let mut pages = 0u32;
    let mut picture_pages = Vec::new();
    let mut stack: Vec<(Dict, Vec<Dict>)> = vec![(root, Vec::new())];
    let mut visited = 0usize;
    let mut leaves = Vec::new();
    // Depth first, in page order.
    while let Some((node, chain)) = stack.pop() {
        visited += 1;
        if visited > MAX_NODES * 20 || leaves.len() as u32 >= max_pages {
            break;
        }
        match doc.get_in(&node, b"Kids").as_array().map(<[Obj]>::to_vec) {
            Some(kids) => {
                let mut below = chain.clone();
                below.push(node.clone());
                for k in kids.iter().rev() {
                    if let Some(kid) = doc.resolve(k).as_dict().cloned() {
                        stack.push((kid, below.clone()));
                    }
                }
            }
            None => leaves.push((node, chain)),
        }
    }
    for (page, chain) in leaves {
        pages += 1;
        let resources = {
            let own = doc.get_in(&page, b"Resources");
            let found = if own == Obj::Null {
                chain
                    .iter()
                    .rev()
                    .find_map(|d| d.get(b"Resources").map(|o| doc.resolve(o)))
                    .unwrap_or(Obj::Null)
            } else {
                own
            };
            found.as_dict().cloned().unwrap_or_default()
        };
        let mut content = Vec::new();
        let contents = doc.get_in(&page, b"Contents");
        let streams: Vec<Obj> = match &contents {
            Obj::Array(a) => a.iter().map(|o| doc.resolve(o)).collect(),
            o => vec![o.clone()],
        };
        for s in streams {
            if let Obj::Stream(s) = s {
                let (d, _) = filters::decode(&doc, &s).unwrap_or_default();
                content.extend_from_slice(&d);
                content.push(b'\n');
            }
        }
        r.new_page();
        let before = r.text.len();
        r.run(&content, &resources, 0);
        if r.text.len() == before {
            let has_image = doc.dict_in(&resources, b"XObject").is_some_and(|x| {
                x.0.iter().any(|(_, o)| {
                    matches!(doc.resolve(o), Obj::Stream(s)
                            if doc.get_in(&s.dict, b"Subtype").as_name() == Some(b"Image"))
                })
            });
            if has_image {
                picture_pages.push(pages - 1);
            }
        }
        if text.len() + r.text.len() >= max_bytes {
            break;
        }
    }
    text.push_str(&r.text);
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    Ok(ExtractedText {
        text,
        pages,
        picture_pages,
        partial: r.partial || *doc.damaged.borrow(),
    })
}

/// A PDF text string (UTF-16BE with a byte order mark, or one byte a
/// character) as text.
fn pdf_string(s: &[u8]) -> String {
    if let Some(rest) = s.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        s.iter().map(|b| char::from(*b)).collect()
    }
}

fn nth_page(doc: &Doc, root: Dict, mut n: u32) -> Option<(Dict, Vec<Dict>)> {
    let mut visited = 0usize;
    let mut chain = Vec::new();
    let page = walk_pages(doc, &root, &mut n, &mut chain, &mut visited, 0)?;
    Some((page, chain))
}

/// The page `n` (counted down as pages are passed) under `node`, with the
/// nodes above it in `chain`. A subtree is skipped by its `/Count` when that
/// is positive; one that says 0 -- or turns out empty -- is walked, so the
/// empty `Pages` nodes some producers leave in the tree don't end the search.
fn walk_pages(
    doc: &Doc,
    node: &Dict,
    n: &mut u32,
    chain: &mut Vec<Dict>,
    visited: &mut usize,
    depth: usize,
) -> Option<Dict> {
    if depth > 64 {
        return None;
    }
    let Some(kids) = doc.get_in(node, b"Kids").as_array().map(<[Obj]>::to_vec) else {
        // A tree whose root is the page itself.
        return (depth == 0 && *n == 0).then(|| node.clone());
    };
    chain.push(node.clone());
    for k in &kids {
        *visited += 1;
        if *visited > MAX_NODES {
            break;
        }
        let Some(kid) = doc.resolve(k).as_dict().cloned() else {
            continue;
        };
        let leaf = doc.get_in(&kid, b"Type").as_name() == Some(b"Page")
            || doc.get_in(&kid, b"Kids") == Obj::Null;
        if leaf {
            if *n == 0 {
                return Some(kid);
            }
            *n -= 1;
            continue;
        }
        let count = doc.get_in(&kid, b"Count").as_int().unwrap_or(0).max(0);
        if count > 0 && i64::from(*n) >= count {
            *n -= count as u32;
            continue;
        }
        if let Some(page) = walk_pages(doc, &kid, n, chain, visited, depth + 1) {
            return Some(page);
        }
    }
    chain.pop();
    None
}

/// Optional content groups off in the default configuration (Illustrator
/// layers made invisible).
fn hidden_groups(doc: &Doc, catalog: &Dict) -> Vec<u32> {
    let Some(oc) = doc.dict_in(catalog, b"OCProperties") else {
        return Vec::new();
    };
    let Some(d) = doc.dict_in(&oc, b"D") else {
        return Vec::new();
    };
    doc.get_in(&d, b"OFF")
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|o| {
                    if let Obj::Ref(n, _) = o {
                        Some(*n)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `FORENSICS_PROBE_E01` + `FORENSICS_PROBE_CASE` (+ `PROBE_LIMIT`, `PROBE_SKIP`):
    /// renders page 1 and reads the text of the case's PDFs straight from the
    /// image and counts the errors, with an example file of each.
    #[test]
    #[ignore]
    fn real_case_pdfs_decode() {
        // `FORENSICS_PROBE_LIST`: a file of paths (one a line) in place of the
        // case, which is then not opened at all.
        let (Ok(image), Ok(case)) = (
            std::env::var("FORENSICS_PROBE_E01"),
            std::env::var("FORENSICS_PROBE_CASE")
                .or_else(|_| std::env::var("FORENSICS_PROBE_LIST")),
        ) else {
            return;
        };
        let num = |k: &str, d: usize| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(d)
        };
        let (limit, skip) = (num("PROBE_LIMIT", usize::MAX), num("PROBE_SKIP", 0));
        let listed = std::env::var("FORENSICS_PROBE_LIST").is_ok();
        let paths: Vec<String> = if listed {
            std::fs::read_to_string(&case)
                .unwrap()
                .lines()
                .filter(|l| l.contains(&std::env::var("PROBE_LIKE").unwrap_or_default()))
                .skip(skip)
                .take(limit)
                .map(String::from)
                .collect()
        } else {
            let case = crate::case::Case::open(std::path::Path::new(&case)).unwrap();
            let mut st = case
                .connection()
                .prepare(
                    "SELECT path FROM file_ref WHERE source_id = 1 AND deleted_on IS NULL \
                     AND lower(name) LIKE '%.pdf' AND address NOT LIKE '%!%' \
                     AND path LIKE ?1 ORDER BY id",
                )
                .unwrap();
            let like = format!("%{}%", std::env::var("PROBE_LIKE").unwrap_or_default());
            st.query_map([like], |r| r.get(0))
                .unwrap()
                .flatten()
                .skip(skip)
                .take(limit)
                .collect()
        };
        let source: std::sync::Arc<dyn crate::datasource::DataSource> = std::sync::Arc::new(
            crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&image))
                .unwrap(),
        );
        let fs = crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(source)
            .unwrap()
            .expect("a filesystem");
        let (mut ok, mut slow) = (0usize, 0usize);
        let mut errors: std::collections::BTreeMap<String, (usize, String)> = Default::default();
        for path in &paths {
            let Ok(src) = fs.open_file(path) else {
                continue;
            };
            let len = src.len().min(512 << 20);
            let Ok(data) = src.read_range(0..len) else {
                continue;
            };
            // An AppleDouble `._x.pdf` or a renamed file is no PDF: not a decode failure.
            if !data
                .iter()
                .take(1024)
                .copied()
                .collect::<Vec<u8>>()
                .windows(5)
                .any(|w| w == b"%PDF-")
            {
                continue;
            }
            let started = std::time::Instant::now();
            let data2 = data.clone();
            let outcome = std::thread::Builder::new()
                .stack_size(256 << 20)
                .spawn(move || {
                    let r = std::panic::catch_unwind(|| {
                        let page = match render(&data2, 0) {
                            Ok(r) => {
                                // Large black areas: images lost to a decoder.
                                crate::viewer::images::tests::black_blobs(&r.image.to_luma8())
                                    .map(|share| format!("BLOB {share} per mille"))
                            }
                            Err(e) => Some(format!("render: {e}")),
                        };
                        let text = extract_text(&data2, 50, 1 << 20)
                            .map(|_| ())
                            .err()
                            .map(|e| format!("text: {e}"));
                        (page, text)
                    });
                    r.unwrap_or((Some("PANIC".into()), None))
                })
                .unwrap()
                .join()
                .unwrap();
            if started.elapsed().as_secs() >= 5 {
                slow += 1;
                println!("SLOW {:?} {path}", started.elapsed());
            }
            let mut failed = false;
            for e in [outcome.0, outcome.1].into_iter().flatten() {
                failed = true;
                let e = e.chars().take(120).collect::<String>();
                println!("FAIL {} bytes: {e} :: {path}", data.len());
                let entry = errors.entry(e).or_insert((0, path.clone()));
                entry.0 += 1;
            }
            if !failed {
                ok += 1;
            }
        }
        println!("PDFS {} ok {ok} slow {slow}", paths.len());
        let mut by_count: Vec<_> = errors.into_iter().collect();
        by_count.sort_by_key(|(_, (n, _))| std::cmp::Reverse(*n));
        for (e, (n, example)) in by_count {
            println!("{n:5}  {e}\n         e.g. {example}");
        }
    }

    /// A small PDF exercising the main paths: fills in three color
    /// spaces, a dashed stroke, clipping, an axial shading pattern, a
    /// Flate image, an inline image, a Type 3 font, a transparency group.
    pub(crate) fn sample_pdf() -> Vec<u8> {
        use std::io::Write;
        let compress = |d: &[u8]| {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(d).unwrap();
            e.finish().unwrap()
        };
        let content = b"1 0 0 rg 10 10 80 80 re f\n0 1 0 0 k 110 10 80 80 re f\n0.5 g 210 10 80 80 re f\n\
q 0 0 1 RG 4 w [6 3] 0 d 10 110 m 290 110 l S Q\n\
q 10 120 80 60 re W n /P0 cs /P0 scn 0 0 300 300 re f Q\n\
q 80 0 0 60 110 120 cm /Im0 Do Q\n\
q 60 0 0 40 210 130 cm BI /W 2 /H 2 /CS /RGB /BPC 8 ID \xff\x00\x00\x00\xff\x00\x00\x00\xff\xff\xff\xff EI Q\n\
BT /F0 30 Tf 10 200 Td (ab) Tj ET\n\
q /G0 gs /Fm0 Do Q\n";
        let image = compress(&[0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 255, 0]);
        let glyph = b"30 0 0 0 20 20 d1 0 0 20 20 re f";
        let form = b"0 0 1 rg 150 200 100 60 re f";
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Resources 5 0 R /Contents 4 0 R >>".to_vec(),
            [format!("<< /Length {} >>\nstream\n", content.len()).into_bytes(), content.to_vec(), b"\nendstream".to_vec()].concat(),
            b"<< /Pattern << /P0 6 0 R >> /XObject << /Im0 7 0 R /Fm0 10 0 R >> /Font << /F0 8 0 R >> /ExtGState << /G0 << /ca 0.5 >> >> >>".to_vec(),
            b"<< /PatternType 2 /Shading << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [10 0 90 0] /Function << /FunctionType 2 /Domain [0 1] /C0 [1 1 0] /C1 [0 0 1] /N 1 >> /Extend [true true] >> >>".to_vec(),
            [format!("<< /Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n", image.len()).into_bytes(), image.clone(), b"\nendstream".to_vec()].concat(),
            b"<< /Type /Font /Subtype /Type3 /FontBBox [0 0 20 20] /FontMatrix [0.05 0 0 0.05 0 0] /CharProcs << /sq 9 0 R >> /Encoding << /Differences [97 /sq /sq] >> /FirstChar 97 /LastChar 98 /Widths [30 30] >>".to_vec(),
            [format!("<< /Length {} >>\nstream\n", glyph.len()).into_bytes(), glyph.to_vec(), b"\nendstream".to_vec()].concat(),
            [format!("<< /Type /XObject /Subtype /Form /BBox [0 0 300 300] /Group << /S /Transparency >> /Length {} >>\nstream\n", form.len()).into_bytes(), form.to_vec(), b"\nendstream".to_vec()].concat(),
        ];
        assemble(&objects)
    }

    fn page_pdf(contents: &[&[u8]]) -> Vec<u8> {
        let kids: Vec<String> = (0..contents.len())
            .map(|i| format!("{} 0 R", 4 + 2 * i))
            .collect();
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            format!("<< /Type /Pages /Kids [{}] /Count {} /Resources << /Font << /F1 3 0 R >> /XObject << /Im0 3 0 R >> >> >>", kids.join(" "), contents.len()).into_bytes(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
        ];
        for (i, c) in contents.iter().enumerate() {
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents {} 0 R >>",
                    5 + 2 * i
                )
                .into_bytes(),
            );
            objects.push(
                [
                    format!("<< /Length {} >>\nstream\n", c.len()).into_bytes(),
                    c.to_vec(),
                    b"\nendstream".to_vec(),
                ]
                .concat(),
            );
        }
        assemble(&objects)
    }

    /// Producers leave empty `Pages` nodes (`/Count 0 /Kids []`) before the
    /// real pages: the page is still found.
    #[test]
    fn empty_page_tree_nodes_do_not_hide_the_pages() {
        let pdf = assemble(&[
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Pages /Parent 2 0 R /Count 0 /Kids [] >>".to_vec(),
            b"<< /Type /Pages /Parent 2 0 R /Count 0 /Kids [3 0 R] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 50] >>".to_vec(),
        ]);
        let r = render(&pdf, 0).unwrap();
        // Scaled up to the target size, in the page's 2:1 shape.
        assert_eq!(r.image.width(), 2 * r.image.height());
        assert_eq!(r.pages, 1);
    }

    #[test]
    fn the_text_of_the_pages_is_read_in_order_without_drawing() {
        let pdf = page_pdf(&[
            b"BT /F1 12 Tf 10 250 Td (Hello) Tj 40 0 Td (world) Tj 0 -20 Td [(Se)-300(cond)] TJ 3 Tr 0 -20 Td (hidden OCR) Tj ET",
            b"BT /F1 12 Tf 10 250 Td (Page two \\(caf\\351\\)) Tj ET",
        ]);
        let t = extract_text(&pdf, 100, 1 << 20).unwrap();
        assert_eq!(t.pages, 2);
        let lines: Vec<&str> = t.text.lines().collect();
        assert_eq!(lines[0], "Hello world");
        assert_eq!(lines[1], "Se cond");
        assert_eq!(lines[2], "hidden OCR");
        assert_eq!(lines[3], "Page two (café)");
        // The limits hold.
        assert_eq!(extract_text(&pdf, 1, 1 << 20).unwrap().pages, 1);
        assert!(extract_text(&pdf, 100, 12).unwrap().text.len() <= 12);
    }

    #[test]
    fn the_registry_indexes_a_pdf_by_its_text() {
        use crate::datasource::memory::BytesSource;
        use crate::viewer::ViewerRegistry;
        let pdf = page_pdf(&[b"BT /F1 12 Tf 10 250 Td (Contrat de bail) Tj ET"]);
        let source: std::sync::Arc<dyn crate::datasource::DataSource> =
            std::sync::Arc::new(BytesSource::new(pdf));
        let mut got = Vec::new();
        let any = ViewerRegistry::with_defaults().index_pieces(
            &source,
            "bail.pdf",
            1 << 20,
            &mut |at, t, _| {
                got.push((at, t));
                true
            },
        );
        assert!(any);
        assert_eq!(got.len(), 1);
        assert!(got[0].1.contains("Contrat de bail"));
    }

    /// `FORENSICS_OCR_HELPER` (the helper binary) and `FORENSICS_OCR_ROOT` (a
    /// folder with `lib/` and `tessdata/`): a page of French text is drawn,
    /// stored as a picture in a PDF, found as a picture-only page and read by
    /// the real engine in its sandbox.
    #[test]
    #[ignore]
    fn a_scanned_pdf_page_is_read_by_the_real_engine() {
        use crate::datasource::memory::BytesSource;
        use crate::ocr::{locate, OcrSession, OcrSetup};
        use crate::viewer::ViewerRegistry;
        use std::io::Write;
        let (Ok(helper), Ok(root)) = (
            std::env::var("FORENSICS_OCR_HELPER"),
            std::env::var("FORENSICS_OCR_ROOT"),
        ) else {
            return;
        };
        let helper = std::path::PathBuf::from(helper);
        let found = locate(helper.parent().unwrap(), std::path::Path::new(&root));
        assert!(found.usable(), "{found:?}");
        // A4, three lines.
        let lines = [
            "Contrat de bail du 12 mars 2024",
            "Facture n\\260 42 : r\\351gl\\351e le 3 avril",
            "Le locataire verse un loyer mensuel de 850 euros.",
        ];
        let mut content = b"BT /F1 18 Tf 60 760 Td 28 TL ".to_vec();
        for l in lines {
            content.extend(format!("({l}) Tj T* ").bytes());
        }
        content.extend(b"ET");
        let mut text_pdf = page_pdf(&[&content]);
        // The MediaBox of page_pdf is 300 x 300: use an A4 one.
        let a4 = String::from_utf8_lossy(&text_pdf).replace("[0 0 300 300]", "[0 0 595 842]");
        text_pdf = a4.into_bytes();
        let page = render_sized(&text_pdf, 0, 3500.0).unwrap().image.to_luma8();
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(page.as_raw()).unwrap();
        let packed = enc.finish().unwrap();
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>".to_vec(),
            [b"<< /Length 36 >>\nstream\n".to_vec(), b"q 595 0 0 842 0 0 cm /Im0 Do Q".to_vec(), b"\nendstream".to_vec()].concat(),
            [format!("<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n", page.width(), page.height(), packed.len()).into_bytes(), packed, b"\nendstream".to_vec()].concat(),
        ];
        let scan = assemble(&objects);
        let source: std::sync::Arc<dyn crate::datasource::DataSource> =
            std::sync::Arc::new(BytesSource::new(scan));
        // Not text: the viewer finds nothing, then finds the picture page.
        assert!(!ViewerRegistry::with_defaults().index_pieces(
            &source,
            "scan.pdf",
            1 << 20,
            &mut |_, _, _| true
        ));
        let mut session = OcrSession::start(&OcrSetup {
            helper,
            library: found.library.clone().unwrap(),
            tessdata: found.tessdata.clone(),
            languages: "fra+eng".into(),
            timeout: std::time::Duration::from_secs(120),
            extra_args: Vec::new(),
        })
        .unwrap();
        println!(
            "engine {} ({}), sandboxed: {}",
            session.engine, session.languages, session.sandboxed
        );
        let mut read = Vec::new();
        let started = std::time::Instant::now();
        ViewerRegistry::with_defaults().ocr_pictures(&source, "scan.pdf", &mut |page, picture| {
            let r = session.recognize(&picture).unwrap();
            read.push((page, r));
            true
        });
        println!("{:?} in {:.1} s", read, started.elapsed().as_secs_f64());
        assert_eq!(read.len(), 1);
        let text = &read[0].1.text;
        assert!(text.contains("Contrat de bail"), "{text}");
        assert!(text.contains("réglée") || text.contains("reglee"), "{text}");
        assert!(text.contains("850 euros"), "{text}");
        assert!(read[0].1.confidence > 60);
    }

    #[test]
    fn a_pdf_of_pictures_and_a_damaged_one_are_told_apart() {
        let pdf = page_pdf(&[b"q 100 0 0 100 0 0 cm /Im0 Do Q"]);
        let t = extract_text(&pdf, 10, 1 << 20).unwrap();
        assert!(t.text.trim().is_empty());
        // Cut anywhere: an error or a text, never a panic.
        for n in (0..pdf.len()).step_by(7) {
            let _ = extract_text(&pdf[..n], 10, 1 << 20);
        }
        assert!(extract_text(b"not a pdf", 10, 100).is_err());
    }

    /// A PDF file of `objects` (numbered from 1, the catalog first).
    fn assemble(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, o) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend_from_slice(o);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
        );
        for o in offsets {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    /// Pages found through a nested page tree, by `/Count`.
    #[test]
    fn pages_are_reached_through_the_tree() {
        let page = |parent: u32, content: u32| {
            format!("<< /Type /Page /Parent {parent} 0 R /MediaBox [0 0 10 10] /Contents {content} 0 R >>").into_bytes()
        };
        let content = |rgb: &str| {
            let c = format!("{rgb} rg 0 0 10 10 re f");
            [
                format!("<< /Length {} >>\nstream\n", c.len()).into_bytes(),
                c.into_bytes(),
                b"\nendstream".to_vec(),
            ]
            .concat()
        };
        let objects = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 3 >>".to_vec(),
            b"<< /Type /Pages /Parent 2 0 R /Kids [4 0 R 5 0 R] /Count 2 >>".to_vec(),
            page(3, 7),
            page(3, 8),
            page(2, 9),
            content("1 0 0"),
            content("0 1 0"),
            content("0 0 1"),
        ];
        let pdf = assemble(&objects);
        for (i, want) in [[255, 0, 0, 255], [0, 255, 0, 255], [0, 0, 255, 255]]
            .iter()
            .enumerate()
        {
            let r = render(&pdf, i as u32).unwrap();
            assert_eq!(r.pages, 3);
            assert_eq!(r.image.to_rgba8().get_pixel(5, 5).0, *want, "page {i}");
        }
        // Beyond the last: the last.
        assert_eq!(
            render(&pdf, 99).unwrap().image.to_rgba8().get_pixel(5, 5).0,
            [0, 0, 255, 255]
        );
    }

    #[test]
    fn a_pdf_is_drawn() {
        let r = render(&sample_pdf(), 0).unwrap();
        assert!(!r.partial && !r.missing_fonts);
        let img = r.image.to_rgba8();
        let s = img.width() as f32 / 300.0;
        // PDF (x, y) to the picture's pixel.
        let at = |x: f32, y: f32| img.get_pixel((x * s) as u32, ((300.0 - y) * s) as u32).0;
        assert_eq!(at(50.0, 50.0), [255, 0, 0, 255]);
        let magenta = at(150.0, 50.0);
        assert!(
            magenta[0] > 200 && magenta[1] < 60 && magenta[2] > 100,
            "{magenta:?}"
        );
        assert_eq!(at(250.0, 50.0), [128, 128, 128, 255]);
        // The shading: yellow on the left, blue on the right.
        let (l, r2) = (at(12.0, 150.0), at(88.0, 150.0));
        assert!(
            l[0] > 200 && l[2] < 60 && r2[2] > 200 && r2[0] < 60,
            "{l:?} {r2:?}"
        );
        // The Type 3 glyphs: squares in the current color (50 % gray),
        // the second one advanced by its width (30 units at 1/20 x 30).
        assert_eq!(at(20.0, 210.0), [128, 128, 128, 255]);
        assert_eq!(at(50.0, 210.0), [255, 255, 255, 255]);
        assert_eq!(at(65.0, 210.0), [128, 128, 128, 255]);
        // The group at half opacity: blue over white.
        let half = at(200.0, 230.0);
        assert!((120..=135).contains(&half[0]) && half[2] == 255, "{half:?}");
    }

    /// A file cut before its catalog, cross-reference table and trailer (they
    /// are written last): the pages are found from the page tree's root, and
    /// the text of a subset font that is gone is left out, not drawn as noise.
    #[test]
    fn a_pdf_cut_before_its_catalog_still_shows_its_pages() {
        let pdf = b"%PDF-1.3\n\
            1 0 obj\n<</Type /Page /Parent 2 0 R /Contents 3 0 R /Resources << /Font << /F1 4 0 R >> >>>>\nendobj\n\
            2 0 obj\n<</Type /Pages /Count 1 /Kids [1 0 R] /MediaBox [0 0 200 100]>>\nendobj\n\
            3 0 obj\n<</Length 70>>\nstream\n1 0 0 rg 10 10 50 50 re f BT /F1 24 Tf 70 40 Td (!\"#$%) Tj ET\nendstream\nendobj\n\
            4 0 obj\n<</Type /Font /Subtype /TrueType /BaseFont /ABCDEF+Calibri /FontDescriptor 9 0 R>>\nendobj\n"
            .to_vec();
        let r = render(&pdf, 0).unwrap();
        assert!(r.missing_fonts);
        let img = r.image.to_rgba8();
        let s = img.width() as f32 / 200.0;
        let at = |x: f32, y: f32| img.get_pixel((x * s) as u32, ((100.0 - y) * s) as u32).0;
        assert_eq!(at(30.0, 30.0), [255, 0, 0, 255]);
        // Where the text would be: still white.
        assert_eq!(at(90.0, 48.0), [255, 255, 255, 255]);
    }

    #[test]
    fn damaged_pdfs_never_panic() {
        let pdf = sample_pdf();
        let mut seed = 0x9E37_79B9_u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        for round in 0..120 {
            let mut d = pdf.clone();
            match round % 3 {
                0 => d.truncate(next() % pdf.len()),
                1 => {
                    for _ in 0..1 + next() % 8 {
                        let at = next() % d.len();
                        d[at] = next() as u8;
                    }
                }
                _ => {
                    let at = next() % d.len();
                    d[at..].fill(b'[');
                }
            }
            let _ = render(&d, 0);
        }
    }

    /// The same on real files (`FORENSICS_PDF_DIR`).
    #[test]
    #[ignore]
    fn damaged_real_pdfs_never_panic() {
        let Ok(dir) = std::env::var("FORENSICS_PDF_DIR") else {
            return;
        };
        let mut seed = 0x51_u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        for p in std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()) {
            if p.extension().and_then(|e| e.to_str()) != Some("pdf") {
                continue;
            }
            let data = std::fs::read(&p).unwrap();
            for round in 0..6 {
                let mut d = data.clone();
                if round % 2 == 0 {
                    d.truncate(next() % data.len());
                } else {
                    for _ in 0..1 + next() % 64 {
                        let at = next() % d.len();
                        d[at] = next() as u8;
                    }
                }
                let _ = render(&d, 0);
            }
            println!("{} ok", p.display());
        }
    }

    /// Renders every PDF/AI of `FORENSICS_PDF_DIR` into
    /// `FORENSICS_PDF_OUT` (`<name>.png`), next to a reference
    /// `ref/<name>.png` when present (e.g. from macOS `sips`) for a mean
    /// difference.
    #[test]
    #[ignore]
    fn pdf_probe() {
        let (Ok(dir), Ok(out)) = (
            std::env::var("FORENSICS_PDF_DIR"),
            std::env::var("FORENSICS_PDF_OUT"),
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
            if ext != "pdf" && ext != "ai" {
                continue;
            }
            let name = p.file_stem().unwrap().to_string_lossy().into_owned();
            let data = std::fs::read(&p).unwrap();
            let t = std::time::Instant::now();
            match std::panic::catch_unwind(|| render(&data, 0)) {
                Ok(Ok(r)) => {
                    let img = r.image.to_rgba8();
                    img.save(format!("{out}/{name}.png")).unwrap();
                    let diff = ::image::open(format!("{dir}/ref/{name}.png"))
                        .ok()
                        .map(|re| {
                            let re = re
                                .resize_exact(
                                    img.width(),
                                    img.height(),
                                    ::image::imageops::FilterType::Triangle,
                                )
                                .to_rgba8();
                            // The reference over white (a transparent page background).
                            let over = |p: &::image::Rgba<u8>, k: usize| {
                                ((u32::from(p[k]) * u32::from(p[3])
                                    + 255 * (255 - u32::from(p[3])))
                                    / 255) as u8
                            };
                            let sum: u64 = img
                                .pixels()
                                .zip(re.pixels())
                                .map(|(a, b)| {
                                    (0..3)
                                        .map(|k| u64::from(a[k].abs_diff(over(b, k))))
                                        .sum::<u64>()
                                })
                                .sum();
                            // Side by side, ours left, reduced.
                            let (w, h) = (img.width(), img.height());
                            let mut both = ::image::RgbaImage::from_pixel(
                                w * 2,
                                h,
                                ::image::Rgba([255, 255, 255, 255]),
                            );
                            ::image::imageops::overlay(&mut both, &img, 0, 0);
                            let flat = ::image::RgbaImage::from_fn(w, h, |x, y| {
                                let p = re.get_pixel(x, y);
                                ::image::Rgba([over(p, 0), over(p, 1), over(p, 2), 255])
                            });
                            ::image::imageops::overlay(&mut both, &flat, i64::from(w), 0);
                            let small = ::image::imageops::thumbnail(
                                &both,
                                1400,
                                1400 * h / (2 * w).max(1),
                            );
                            small.save(format!("{out}/{name}_cmp.png")).unwrap();
                            sum as f64 / (img.width() as f64 * img.height() as f64 * 3.0)
                        });
                    println!(
                        "OK   {name} {}x{} partial={} fonts={} pages={} {:?} ms diff={diff:?}",
                        img.width(),
                        img.height(),
                        r.partial,
                        r.missing_fonts,
                        r.pages,
                        t.elapsed().as_millis()
                    );
                }
                Ok(Err(e)) => println!("ERR  {name}: {e}"),
                Err(_) => println!("PANIC {name}"),
            }
        }
    }
}

#[cfg(test)]
mod text_probe {
    /// `FORENSICS_PDF_DIR`: PDFs; writes each one's text to `ours/<name>.txt`.
    #[test]
    #[ignore]
    fn real_pdf_text() {
        let Ok(dir) = std::env::var("FORENSICS_PDF_DIR") else {
            return;
        };
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "pdf") {
                continue;
            }
            let data = std::fs::read(&p).unwrap();
            let t = std::time::Instant::now();
            match super::extract_text(&data, 20_000, 64 << 20) {
                Ok(x) => {
                    println!(
                        "{}: {} pages, {} picture pages, {} chars, {} ms, partial={}",
                        p.file_name().unwrap().to_string_lossy(),
                        x.pages,
                        x.picture_pages.len(),
                        x.text.chars().count(),
                        t.elapsed().as_millis(),
                        x.partial
                    );
                    let name = p.file_stem().unwrap().to_string_lossy().to_string();
                    std::fs::write(
                        std::path::Path::new(&dir)
                            .join("ours")
                            .join(format!("{name}.txt")),
                        x.text,
                    )
                    .unwrap();
                }
                Err(err) => println!("{}: {err}", p.display()),
            }
        }
    }
}
