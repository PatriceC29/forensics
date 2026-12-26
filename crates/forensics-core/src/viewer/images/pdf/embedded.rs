//! What a PDF carries inside itself, for "Inclure les fichiers incorporés":
//! its **pictures** (a JPEG or JPEG 2000 image stream is the file itself,
//! extracted as stored; other encodings are decoded here and re-encoded
//! as PNG), its **page thumbnails**, and its **attached files** (the
//! `EmbeddedFiles` name tree, `FileAttachment` annotations, associated
//! files) with the name, description, MIME type, dates and checksum the
//! file specification declares -- the checksum is checked.
//!
//! A PDF that stays locked (no known password) gives nothing. All
//! bytes are produced here, bounded: a PDF is read whole by this engine
//! anyway.

use std::collections::{BTreeMap, HashSet};

use md5::{Digest, Md5};

use super::document::Doc;
use super::filters;
use super::object::{Dict, Obj};

/// Pages visited at most.
const MAX_PAGES: usize = 100_000;
/// Re-encoded (non-JPEG) pictures at most, each of at most this many pixels.
const MAX_REENCODED: usize = 300;
const MAX_REENCODED_PIXELS: u64 = 16_000_000;
/// Bytes of parts produced at most.
const MAX_TOTAL: usize = 1 << 30;

pub(crate) struct Part {
    /// Path inside the PDF's element tree (`images/image-12.jpg`).
    pub path: String,
    pub meta: Vec<(String, String)>,
    pub data: Vec<u8>,
}

/// A PDF text string (UTF-16BE with a mark, UTF-8 with a mark, else
/// Latin-1 as an approximation of PDFDocEncoding).
fn text(b: &[u8]) -> String {
    if let Some(rest) = b.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if let Some(rest) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else {
        b.iter().map(|&c| c as char).collect()
    }
}

/// `D:YYYYMMDDHHmmSSOHH'mm'` as `YYYY-MM-DD HH:MM:SS` with its offset.
fn date(b: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(b);
    let s = s.trim().strip_prefix("D:").unwrap_or(&s);
    let digit = |r: std::ops::Range<usize>, default: &str| -> String {
        s.get(r)
            .filter(|t| t.bytes().all(|c| c.is_ascii_digit()) && !t.is_empty())
            .unwrap_or(default)
            .to_string()
    };
    let year = s
        .get(0..4)
        .filter(|y| y.bytes().all(|c| c.is_ascii_digit()))?;
    let out = format!(
        "{year}-{}-{} {}:{}:{}",
        digit(4..6, "01"),
        digit(6..8, "01"),
        digit(8..10, "00"),
        digit(10..12, "00"),
        digit(12..14, "00"),
    );
    let zone = s.get(14..).unwrap_or("").replace('\'', "");
    Some(match zone.chars().next() {
        Some('Z') => format!("{out} UTC"),
        Some(c @ ('+' | '-')) => {
            let hh = zone.get(1..3).unwrap_or("00");
            let mm = zone.get(3..5).unwrap_or("00");
            format!("{out} UTC{c}{hh}:{mm}")
        }
        _ => out,
    })
}

fn name_of(o: &Obj) -> Option<String> {
    o.as_name().map(|n| String::from_utf8_lossy(n).into_owned())
}

fn safe(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let s = s.trim().to_string();
    if s.is_empty() {
        "unnamed".into()
    } else {
        s
    }
}

struct Page {
    number: usize,
    dict: Dict,
    resources: Dict,
}

/// Every page with its (possibly inherited) resources.
fn pages(doc: &Doc, root: Dict) -> Vec<Page> {
    let mut out = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    // (node, inherited resources)
    let mut stack: Vec<(Dict, Dict)> = vec![(root, Dict::default())];
    while let Some((node, inherited)) = stack.pop() {
        if out.len() >= MAX_PAGES {
            break;
        }
        let resources = doc.dict_in(&node, b"Resources").unwrap_or(inherited);
        match doc.get_in(&node, b"Kids").as_array().map(<[Obj]>::to_vec) {
            Some(kids) => {
                // Pushed reversed: the first kid is visited first.
                for k in kids.iter().rev() {
                    if let Obj::Ref(n, _) = k {
                        if !seen.insert(*n) {
                            continue;
                        }
                    }
                    if let Some(d) = doc.resolve(k).as_dict().cloned() {
                        stack.push((d, resources.clone()));
                    }
                }
            }
            None => out.push(Page {
                number: out.len() + 1,
                dict: node,
                resources,
            }),
        }
    }
    out
}

/// The image XObjects `resources` names (forms followed a few levels).
fn images_in(
    doc: &Doc,
    resources: &Dict,
    depth: usize,
    seen: &mut HashSet<u32>,
    out: &mut Vec<u32>,
) {
    let Some(xobjects) = doc.dict_in(resources, b"XObject") else {
        return;
    };
    for (_, o) in &xobjects.0 {
        let Obj::Ref(n, _) = o else { continue };
        let Obj::Stream(s) = doc.get(*n) else {
            continue;
        };
        match doc.get_in(&s.dict, b"Subtype").as_name() {
            Some(b"Image") => out.push(*n),
            Some(b"Form") if depth < 4 && seen.insert(*n) => {
                if let Some(r) = doc.dict_in(&s.dict, b"Resources") {
                    images_in(doc, &r, depth + 1, seen, out);
                }
            }
            _ => {}
        }
    }
}

fn describe(doc: &Doc, d: &Dict) -> Vec<(String, String)> {
    let mut meta = Vec::new();
    let int = |k: &[u8]| doc.get_in(d, k).as_int();
    if let (Some(w), Some(h)) = (int(b"Width"), int(b"Height")) {
        meta.push(("Size in pixels".into(), format!("{w} × {h}")));
    }
    if let Some(b) = int(b"BitsPerComponent") {
        meta.push(("Bits per component".into(), b.to_string()));
    }
    let cs = match doc.get_in(d, b"ColorSpace") {
        Obj::Name(n) => Some(String::from_utf8_lossy(&n).into_owned()),
        Obj::Array(a) => a.first().and_then(|o| {
            doc.resolve(o)
                .as_name()
                .map(|n| String::from_utf8_lossy(n).into_owned())
        }),
        _ => None,
    };
    if let Some(cs) = cs {
        meta.push(("Color space".into(), cs));
    }
    let filters: Vec<String> = match doc.get_in(d, b"Filter") {
        Obj::Name(n) => vec![String::from_utf8_lossy(&n).into_owned()],
        Obj::Array(a) => a.iter().filter_map(|o| name_of(&doc.resolve(o))).collect(),
        _ => Vec::new(),
    };
    if !filters.is_empty() {
        meta.push(("Filters".into(), filters.join(" + ")));
    }
    if doc.get_in(d, b"SMask") != Obj::Null {
        meta.push(("Soft mask".into(), "yes".into()));
    }
    meta
}

/// One picture XObject as a part: the stored JPEG/JPEG 2000, or PNG.
fn picture(
    doc: &Doc,
    n: u32,
    path_dir: &str,
    path_name: &str,
    mut meta: Vec<(String, String)>,
    reencoded: &mut usize,
) -> Option<Part> {
    let Obj::Stream(s) = doc.get(n) else {
        return None;
    };
    let dec = filters::decode_stream(doc, &s);
    let mut all = vec![("PDF object".to_string(), format!("{n} 0 R"))];
    all.extend(describe(doc, &s.dict));
    all.append(&mut meta);
    let (ext, data) = match dec.codec.as_ref().map(|(c, _)| &c[..]) {
        Some(b"DCTDecode" | b"DCT") => ("jpg", dec.data),
        Some(b"JPXDecode") => ("jp2", dec.data),
        // JBIG2 data alone isn't a file.
        Some(_) => return None,
        None => {
            if *reencoded >= MAX_REENCODED {
                return None;
            }
            let pix =
                super::image::decode(doc, &s.dict, &s.raw, &Dict::default(), [0.0, 0.0, 0.0, 1.0])?;
            let (w, h) = (pix.pixmap.width(), pix.pixmap.height());
            if (w as u64) * (h as u64) > MAX_REENCODED_PIXELS {
                return None;
            }
            let mut rgba = Vec::with_capacity(w as usize * h as usize * 4);
            for p in pix.pixmap.pixels() {
                let c = p.demultiply();
                rgba.extend([c.red(), c.green(), c.blue(), c.alpha()]);
            }
            let image = ::image::RgbaImage::from_raw(w, h, rgba)?;
            let mut png = Vec::new();
            ::image::DynamicImage::ImageRgba8(image)
                .write_to(
                    &mut std::io::Cursor::new(&mut png),
                    ::image::ImageFormat::Png,
                )
                .ok()?;
            *reencoded += 1;
            all.push((
                "Stored as".into(),
                "decoded samples, re-encoded here as PNG".into(),
            ));
            ("png", png)
        }
    };
    Some(Part {
        path: format!("{path_dir}/{path_name}.{ext}"),
        meta: all,
        data,
    })
}

/// A file specification as a part: its stream and what it declares.
fn attachment(
    doc: &Doc,
    spec: &Dict,
    used: &mut HashSet<u32>,
    names: &mut BTreeMap<String, u32>,
    extra: Vec<(String, String)>,
) -> Option<Part> {
    let ef = doc.dict_in(spec, b"EF")?;
    let key = [b"UF".as_slice(), b"F", b"DOS", b"Mac", b"Unix"]
        .into_iter()
        .find(|k| ef.get(k).is_some())?;
    let Obj::Ref(n, _) = ef.get(key)? else {
        return None;
    };
    if !used.insert(*n) {
        return None;
    }
    let Obj::Stream(s) = doc.get(*n) else {
        return None;
    };
    let (data, partial) = filters::decode(doc, &s).ok()?;
    let file_name = [b"UF".as_slice(), b"F"]
        .into_iter()
        .find_map(|k| doc.get_in(spec, k).as_str().map(text))
        .unwrap_or_else(|| "attachment".into());
    let mut meta = vec![
        ("PDF object".to_string(), format!("{n} 0 R")),
        ("File name".into(), file_name.clone()),
    ];
    if let Some(d) = doc.get_in(spec, b"Desc").as_str() {
        meta.push(("Description".into(), text(d)));
    }
    if let Some(m) = name_of(&doc.get_in(&s.dict, b"Subtype")) {
        meta.push(("MIME type".into(), m));
    }
    if let Some(p) = doc.dict_in(&s.dict, b"Params") {
        if let Some(size) = doc.get_in(&p, b"Size").as_int() {
            let ok = size as usize == data.len();
            meta.push((
                "Size (declared)".into(),
                format!(
                    "{size}{}",
                    if ok { "" } else { " (does not match the data)" }
                ),
            ));
        }
        for (label, key) in [
            ("Created", b"CreationDate".as_slice()),
            ("Modified", b"ModDate"),
        ] {
            if let Some(d) = doc.get_in(&p, key).as_str().and_then(date) {
                meta.push((label.into(), d));
            }
        }
        if let Some(sum) = doc
            .get_in(&p, b"CheckSum")
            .as_str()
            .filter(|s| s.len() == 16)
        {
            let declared: String = sum.iter().map(|b| format!("{b:02x}")).collect();
            let computed: String = Md5::digest(&data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let verdict = if declared == computed {
                "matches"
            } else {
                "DOES NOT MATCH the data"
            };
            meta.push((
                "Checksum (MD5, declared)".into(),
                format!("{declared} ({verdict})"),
            ));
        }
    }
    if partial {
        meta.push((
            "Data".into(),
            "damaged stream: decoded as far as possible".into(),
        ));
    }
    meta.extend(extra);
    let base = safe(file_name.rsplit(['/', '\\']).next().unwrap_or(&file_name));
    let count = names.entry(base.clone()).or_insert(0);
    *count += 1;
    let unique = if *count == 1 {
        base
    } else {
        format!("{count}-{base}")
    };
    Some(Part {
        path: format!("attachments/{unique}"),
        meta,
        data,
    })
}

/// Specifications in a name tree (`Names` pairs, `Kids` nodes).
fn name_tree(doc: &Doc, node: &Dict, depth: usize, seen: &mut HashSet<u32>, out: &mut Vec<Dict>) {
    if depth > 16 || out.len() > 100_000 {
        return;
    }
    if let Some(names) = doc.get_in(node, b"Names").as_array() {
        for pair in names.chunks(2) {
            if let Some(spec) = pair.get(1).and_then(|o| doc.resolve(o).as_dict().cloned()) {
                out.push(spec);
            }
        }
    }
    if let Some(kids) = doc.get_in(node, b"Kids").as_array().map(<[Obj]>::to_vec) {
        for k in kids {
            if let Obj::Ref(n, _) = k {
                if !seen.insert(n) {
                    continue;
                }
            }
            if let Some(d) = doc.resolve(&k).as_dict().cloned() {
                name_tree(doc, &d, depth + 1, seen, out);
            }
        }
    }
}

pub(crate) fn parts(data: &[u8]) -> Vec<Part> {
    let doc = Doc::open(data);
    if doc.locked {
        return Vec::new();
    }
    let Some(catalog) = doc.dict_in(&doc.trailer, b"Root") else {
        return Vec::new();
    };
    let page_list = doc
        .pages_root(&catalog)
        .map(|p| pages(&doc, p))
        .unwrap_or_default();
    let mut out: Vec<Part> = Vec::new();
    let mut total = 0usize;
    let mut push = |out: &mut Vec<Part>, p: Part| {
        total += p.data.len();
        if total <= MAX_TOTAL {
            out.push(p);
        }
    };

    // Pictures, with the pages that draw them.
    let mut used_on: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for page in &page_list {
        let mut found = Vec::new();
        images_in(&doc, &page.resources, 0, &mut HashSet::new(), &mut found);
        for n in found {
            let pages = used_on.entry(n).or_default();
            if !pages.contains(&page.number) {
                pages.push(page.number);
            }
        }
    }
    let mut reencoded = 0;
    for (n, on) in &used_on {
        let list: Vec<String> = on.iter().take(50).map(|p| p.to_string()).collect();
        let more = if on.len() > 50 { ", ..." } else { "" };
        let meta = vec![
            ("Embedded in".to_string(), "PDF document".to_string()),
            ("Kind".into(), "picture".into()),
            ("Used on pages".into(), format!("{}{more}", list.join(", "))),
        ];
        if let Some(p) = picture(
            &doc,
            *n,
            "images",
            &format!("image-{n}"),
            meta,
            &mut reencoded,
        ) {
            push(&mut out, p);
        }
    }

    // Page thumbnails.
    for page in &page_list {
        if let Obj::Ref(n, _) = page.dict.get(b"Thumb").cloned().unwrap_or(Obj::Null) {
            let meta = vec![
                ("Embedded in".to_string(), "PDF document".to_string()),
                ("Kind".into(), "page thumbnail".into()),
                ("Page".into(), page.number.to_string()),
            ];
            if let Some(p) = picture(
                &doc,
                n,
                "thumbnails",
                &format!("page-{}", page.number),
                meta,
                &mut reencoded,
            ) {
                push(&mut out, p);
            }
        }
    }

    // Attached files: the name tree, annotations, associated files.
    let mut used = HashSet::new();
    let mut names = BTreeMap::new();
    let mut specs: Vec<(Dict, Vec<(String, String)>)> = Vec::new();
    let base = vec![
        ("Embedded in".to_string(), "PDF document".to_string()),
        ("Kind".into(), "attached file".into()),
    ];
    if let Some(tree) = doc
        .dict_in(&catalog, b"Names")
        .and_then(|n| doc.dict_in(&n, b"EmbeddedFiles"))
    {
        let mut found = Vec::new();
        name_tree(&doc, &tree, 0, &mut HashSet::new(), &mut found);
        for s in found {
            let mut m = base.clone();
            m.push(("Found in".into(), "document attachments (name tree)".into()));
            specs.push((s, m));
        }
    }
    for page in &page_list {
        let annots = doc
            .get_in(&page.dict, b"Annots")
            .as_array()
            .map(<[Obj]>::to_vec)
            .unwrap_or_default();
        for a in annots {
            let Some(annot) = doc.resolve(&a).as_dict().cloned() else {
                continue;
            };
            if doc.get_in(&annot, b"Subtype").as_name() != Some(b"FileAttachment") {
                continue;
            }
            if let Some(spec) = doc.dict_in(&annot, b"FS") {
                let mut m = base.clone();
                m.push((
                    "Found in".into(),
                    format!("file attachment annotation, page {}", page.number),
                ));
                if let Some(c) = doc.get_in(&annot, b"Contents").as_str() {
                    m.push(("Annotation text".into(), text(c)));
                }
                if let Some(t) = doc.get_in(&annot, b"T").as_str() {
                    m.push(("Annotation author".into(), text(t)));
                }
                if let Some(d) = doc.get_in(&annot, b"M").as_str().and_then(date) {
                    m.push(("Annotation modified".into(), d));
                }
                specs.push((spec, m));
            }
        }
    }
    if let Some(af) = doc.get_in(&catalog, b"AF").as_array() {
        for o in af {
            if let Some(spec) = doc.resolve(o).as_dict().cloned() {
                let mut m = base.clone();
                m.push(("Found in".into(), "associated files (AF)".into()));
                specs.push((spec, m));
            }
        }
    }
    for (spec, meta) in specs {
        if let Some(mut p) = attachment(&doc, &spec, &mut used, &mut names, Vec::new()) {
            // The route to it first, then what the specification said.
            let mut all = meta;
            all.append(&mut p.meta);
            p.meta = all;
            push(&mut out, p);
        }
    }
    out
}
