//! Office documents (§12): Word, Excel and PowerPoint (OOXML: `.docx`,
//! `.xlsx`, `.pptx` and their macro/template variants) and OpenDocument
//! (`.odt`, `.ods`, `.odp`), read from their ZIP and XML parts here --
//! text, headings, bold/italic, tables, sheets cell by cell, slides -- and
//! shown as structured content, never handed to the platform.
//!
//! What matters to an examiner is kept even where a word processor hides
//! it: **tracked changes** (deleted text struck through, inserted text
//! marked), **comments** with their author and date, footnotes, headers and
//! footers, a slide's speaker notes, **hidden sheets** (named as such), and
//! the document's **properties** (author, last modified by, dates,
//! revision, editing time, application). Not shown: embedded pictures and
//! charts, layout. A workbook's sheet and a presentation's slide are its
//! pages.
//!
//! Recognized by content: a ZIP holding `word/document.xml`,
//! `xl/workbook.xml` or `ppt/presentation.xml`, or whose `mimetype` names an
//! OpenDocument text, spreadsheet or presentation; any other ZIP is left to
//! the archive listing.

use std::collections::HashMap;
use std::sync::Arc;

use super::oldoffice::{excel_date, is_date_format};
use super::xml::{self, El, Node};
use super::{Block, Run, ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{archive, FileSystem};

/// Rows of a sheet shown at most.
/// A sheet's or table's text, all its cells together, at most (repeated
/// cells and shared strings are copies: their sum, not the file, is bounded).
const MAX_SHEET_TEXT: usize = 64 << 20;
const MAX_ROWS: usize = 5_000;
/// Columns of a sheet shown at most.
const MAX_COLS: usize = 256;
/// Blocks of a document shown at most.
const MAX_BLOCKS: usize = 50_000;
/// Slides or sheets at most.
const MAX_PAGES: usize = 2_000;

const EXTENSIONS: &[&str] = &[
    "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "pptx", "pptm", "potx", "potm",
    "ppsx", "ppsm", "odt", "ott", "ods", "ots", "odp", "otp",
];

pub struct OfficeViewer;

impl ViewerProvider for OfficeViewer {
    fn name(&self) -> &'static str {
        "office"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        if !head.starts_with(b"PK\x03\x04") {
            return false;
        }
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        let has = |needle: &[u8]| head.windows(needle.len()).any(|w| w == needle);
        EXTENSIONS.contains(&ext.as_str())
            || has(b"[Content_Types].xml")
            || has(b"mimetypeapplication/vnd.oasis.opendocument")
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let Some(zip) = archive::open(Arc::clone(source), Some(name))? else {
            return Ok(None);
        };
        let doc = Package {
            fs: zip.as_ref(),
            notes: std::cell::RefCell::new(Vec::new()),
        };
        let out = if doc.has("/word/document.xml") {
            docx(&doc)?
        } else if doc.has("/xl/workbook.xml") {
            xlsx(&doc, options.page)?
        } else if doc.has("/ppt/presentation.xml") {
            pptx(&doc, options.page)?
        } else {
            match doc
                .read("/mimetype")
                .map(|m| String::from_utf8_lossy(&m).into_owned())
            {
                Some(m) if m.contains("opendocument.text") => odf_text(&doc)?,
                Some(m) if m.contains("opendocument.spreadsheet") => odf_sheet(&doc, options.page)?,
                Some(m) if m.contains("opendocument.presentation") => {
                    odf_slides(&doc, options.page)?
                }
                _ => return Ok(None),
            }
        };
        let mut out = out;
        out.notes.extend(doc.notes.into_inner());
        Ok(Some(out))
    }
}

/// The document's ZIP, its parts read by path.
struct Package<'a> {
    fs: &'a dyn FileSystem,
    notes: std::cell::RefCell<Vec<ViewerNote>>,
}

impl Package<'_> {
    fn has(&self, path: &str) -> bool {
        self.fs.open_file(path).is_ok()
    }

    fn read(&self, path: &str) -> Option<Vec<u8>> {
        let f = self.fs.open_file(path).ok()?;
        if f.len() > xml::MAX_XML as u64 {
            self.note(ViewerNote::Truncated);
            return None;
        }
        match f.read_range(0..f.len()) {
            Ok(b) => Some(b),
            Err(_) => {
                self.note(ViewerNote::Unreadable);
                None
            }
        }
    }

    fn xml(&self, path: &str) -> Option<El> {
        let bytes = self.read(path)?;
        match xml::parse(&bytes) {
            Ok(e) => Some(e),
            Err(_) => {
                self.note(ViewerNote::Partial);
                None
            }
        }
    }

    fn note(&self, n: ViewerNote) {
        let mut notes = self.notes.borrow_mut();
        if !notes.contains(&n) {
            notes.push(n);
        }
    }

    /// A part's relationships (`Id` -> target path, absolute in the ZIP).
    fn rels(&self, part: &str) -> HashMap<String, String> {
        let (dir, file) = part.rsplit_once('/').unwrap_or(("", part));
        let mut out = HashMap::new();
        if let Some(root) = self.xml(&format!("{dir}/_rels/{file}.rels")) {
            for r in root.children_named("Relationship") {
                if r.attr("TargetMode") == Some("External") {
                    continue;
                }
                if let (Some(id), Some(target)) = (r.attr("Id"), r.attr("Target")) {
                    out.insert(id.to_string(), resolve(dir, target));
                }
            }
        }
        out
    }
}

/// `target` relative to folder `dir` (both ZIP paths), `..` resolved.
fn resolve(dir: &str, target: &str) -> String {
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        dir.split('/').filter(|p| !p.is_empty()).collect()
    };
    for p in target.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

// --- Properties ---------------------------------------------------------------

/// OOXML's `docProps/core.xml` and `app.xml`, as `(code, value)` -- the
/// codes are translated by the view.
fn ooxml_properties(doc: &Package) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut push = |code: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.trim().is_empty()) {
            out.push((code.to_string(), v.trim().to_string()));
        }
    };
    if let Some(core) = doc.xml("/docProps/core.xml") {
        let get = |n: &str| core.child(n).map(|e| e.text());
        push("title", get("title"));
        push("subject", get("subject"));
        push("creator", get("creator"));
        push("lastModifiedBy", get("lastModifiedBy"));
        push("created", get("created"));
        push("modified", get("modified"));
        push("lastPrinted", get("lastPrinted"));
        push("revision", get("revision"));
        push("keywords", get("keywords"));
        push("description", get("description"));
        push("category", get("category"));
    }
    if let Some(app) = doc.xml("/docProps/app.xml") {
        let get = |n: &str| app.child(n).map(|e| e.text());
        push("application", get("Application"));
        push("appVersion", get("AppVersion"));
        push("company", get("Company"));
        push("manager", get("Manager"));
        push("template", get("Template"));
        push("totalTime", get("TotalTime").map(|m| format!("{m} min")));
        push("pages", get("Pages"));
        push("words", get("Words"));
    }
    out
}

/// OpenDocument's `meta.xml`, same codes.
fn odf_properties(doc: &Package) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(root) = doc.xml("/meta.xml") else {
        return out;
    };
    let Some(meta) = root.child("meta") else {
        return out;
    };
    let mut push = |code: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.trim().is_empty()) {
            out.push((code.to_string(), v.trim().to_string()));
        }
    };
    let get = |n: &str| meta.child(n).map(|e| e.text());
    push("title", get("title"));
    push("subject", get("subject"));
    push("creator", get("initial-creator"));
    push("lastModifiedBy", get("creator"));
    push("created", get("creation-date"));
    push("modified", get("date"));
    push("lastPrinted", get("print-date"));
    push("revision", get("editing-cycles"));
    push("totalTime", get("editing-duration"));
    push("application", get("generator"));
    push("keywords", get("keyword"));
    push("description", get("description"));
    if let Some(stats) = meta.child("document-statistic") {
        push("pages", stats.attr("page-count").map(String::from));
        push("words", stats.attr("word-count").map(String::from));
    }
    out
}

// --- Word ---------------------------------------------------------------------

/// Formatting and tracked-change state while walking a paragraph.
#[derive(Clone, Copy, Default)]
struct Ctx {
    deleted: bool,
    inserted: bool,
}

fn docx(doc: &Package) -> Result<ViewerOutput, ForensicsError> {
    let body_root = doc
        .xml("/word/document.xml")
        .ok_or_else(|| ForensicsError::Viewer("document Word illisible".into()))?;
    let styles = word_styles(doc);
    let mut blocks = Vec::new();
    if let Some(body) = body_root.child("body") {
        word_blocks(body, &styles, &mut blocks);
    }
    // Headers and footers, footnotes, endnotes, comments.
    let rels = doc.rels("/word/document.xml");
    let mut headers: Vec<&String> = rels
        .values()
        .filter(|t| t.contains("/header") || t.contains("/footer"))
        .collect();
    headers.sort();
    let mut part_blocks = Vec::new();
    for path in headers {
        if let Some(root) = doc.xml(path) {
            word_blocks(&root, &styles, &mut part_blocks);
        }
    }
    if !part_blocks.is_empty() {
        blocks.push(Block::Section {
            title: "headersFooters".into(),
        });
        blocks.append(&mut part_blocks);
    }
    for (path, item, title) in [
        ("/word/footnotes.xml", "footnote", "footnotes"),
        ("/word/endnotes.xml", "endnote", "endnotes"),
    ] {
        let Some(root) = doc.xml(path) else { continue };
        let mut notes = Vec::new();
        for n in root.children_named(item) {
            // Ids 0 and -1 are the separators.
            if n.attr("type").is_some() {
                continue;
            }
            let id = n.attr("id").unwrap_or("");
            let mut inner = Vec::new();
            word_blocks(n, &styles, &mut inner);
            prefix_first(&mut inner, &format!("[{id}] "));
            notes.append(&mut inner);
        }
        if !notes.is_empty() {
            blocks.push(Block::Section {
                title: title.into(),
            });
            blocks.append(&mut notes);
        }
    }
    if let Some(root) = doc.xml("/word/comments.xml") {
        let mut comments = Vec::new();
        for c in root.children_named("comment") {
            let who = c.attr("author").unwrap_or("");
            let when = c.attr("date").unwrap_or("");
            let mut inner = Vec::new();
            word_blocks(c, &styles, &mut inner);
            prefix_first(&mut inner, &format!("{who} ({when}) : "));
            comments.append(&mut inner);
        }
        if !comments.is_empty() {
            blocks.push(Block::Section {
                title: "comments".into(),
            });
            blocks.append(&mut comments);
        }
    }
    cap_blocks(doc, &mut blocks);
    let content = ViewerContent::Document {
        properties: ooxml_properties(doc),
        blocks,
        page_labels: Vec::new(),
    };
    Ok(ViewerOutput::content("office", content, 0, 1, Vec::new()))
}

/// Style id -> heading level (1-9), from `styles.xml`: a style named
/// "heading N" (names are English whatever the document's language;
/// localized ids such as `Titre1` map to them) or "Title", or with an
/// outline level.
fn word_styles(doc: &Package) -> HashMap<String, u8> {
    let mut out = HashMap::new();
    let Some(root) = doc.xml("/word/styles.xml") else {
        return out;
    };
    for s in root.children_named("style") {
        let Some(id) = s.attr("styleId") else {
            continue;
        };
        let name = s
            .child("name")
            .and_then(|n| n.attr("val"))
            .unwrap_or("")
            .to_ascii_lowercase();
        let level = if name == "title" {
            Some(1)
        } else if let Some(n) = name.strip_prefix("heading ") {
            n.trim().parse::<u8>().ok()
        } else {
            s.child("pPr")
                .and_then(|p| p.child("outlineLvl"))
                .and_then(|o| o.attr("val"))
                .and_then(|v| v.parse::<u8>().ok())
                .map(|v| v + 1)
        };
        if let Some(l) = level.filter(|l| (1..=9).contains(l)) {
            out.insert(id.to_string(), l);
        }
    }
    out
}

/// The blocks below `parent` (a body, a cell, a header, a comment...).
fn word_blocks(parent: &El, styles: &HashMap<String, u8>, out: &mut Vec<Block>) {
    for e in parent.elements() {
        if out.len() >= MAX_BLOCKS {
            return;
        }
        match e.name.as_str() {
            "p" => word_paragraph(e, styles, out),
            "tbl" => {
                let rows = e
                    .children_named("tr")
                    .map(|tr| {
                        tr.children_named("tc")
                            .map(|tc| {
                                let mut inner = Vec::new();
                                word_blocks(tc, styles, &mut inner);
                                blocks_text(&inner)
                            })
                            .collect()
                    })
                    .collect();
                out.push(Block::Table { rows });
            }
            // Content controls, inserted/deleted/moved block-level wrappers.
            "sdt" | "sdtContent" | "customXml" | "ins" | "del" | "moveFrom" | "moveTo" => {
                word_blocks(e, styles, out)
            }
            _ => {}
        }
    }
}

fn word_paragraph(p: &El, styles: &HashMap<String, u8>, out: &mut Vec<Block>) {
    let ppr = p.child("pPr");
    let level = ppr
        .and_then(|pp| pp.child("pStyle"))
        .and_then(|s| s.attr("val"))
        .and_then(|id| styles.get(id).copied())
        .or_else(|| {
            ppr.and_then(|pp| pp.child("outlineLvl"))
                .and_then(|o| o.attr("val"))
                .and_then(|v| v.parse::<u8>().ok())
                .map(|v| v + 1)
                .filter(|l| *l <= 9)
        });
    let mut runs = Vec::new();
    let mut page_break = false;
    word_runs(p, Ctx::default(), &mut runs, &mut page_break);
    if page_break {
        out.push(Block::PageBreak);
    }
    let runs = merge_runs(runs);
    match level {
        Some(level) => out.push(Block::Heading { level, runs }),
        None => out.push(Block::Paragraph { runs }),
    }
}

/// The runs inside a paragraph (through hyperlinks, fields, smart tags,
/// tracked insertions and deletions).
fn word_runs(e: &El, ctx: Ctx, out: &mut Vec<Run>, page_break: &mut bool) {
    for c in e.elements() {
        match c.name.as_str() {
            "r" => {
                let rpr = c.child("rPr");
                let on = |n: &str| {
                    rpr.and_then(|r| r.child(n))
                        .is_some_and(|b| !matches!(b.attr("val"), Some("0" | "false" | "none")))
                };
                let base = Run {
                    bold: on("b"),
                    italic: on("i"),
                    underline: on("u"),
                    deleted: ctx.deleted || on("strike"),
                    inserted: ctx.inserted,
                    ..Default::default()
                };
                for t in c.elements() {
                    let text = match t.name.as_str() {
                        "t" | "delText" => t.text(),
                        "tab" => "\t".into(),
                        "br" | "cr" => {
                            if t.attr("type") == Some("page") {
                                *page_break = true;
                                continue;
                            }
                            "\n".into()
                        }
                        "noBreakHyphen" => "\u{2011}".into(),
                        "sym" => t
                            .attr("char")
                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                            .and_then(char::from_u32)
                            .map(String::from)
                            .unwrap_or_default(),
                        _ => continue,
                    };
                    out.push(Run {
                        text,
                        ..base.clone()
                    });
                }
            }
            "del" | "moveFrom" => word_runs(
                c,
                Ctx {
                    deleted: true,
                    ..ctx
                },
                out,
                page_break,
            ),
            "ins" | "moveTo" => word_runs(
                c,
                Ctx {
                    inserted: true,
                    ..ctx
                },
                out,
                page_break,
            ),
            "hyperlink" | "smartTag" | "fldSimple" | "sdt" | "sdtContent" | "customXml" => {
                word_runs(c, ctx, out, page_break)
            }
            _ => {}
        }
    }
}

// --- Excel --------------------------------------------------------------------

fn xlsx(doc: &Package, page: u32) -> Result<ViewerOutput, ForensicsError> {
    let wb = doc
        .xml("/xl/workbook.xml")
        .ok_or_else(|| ForensicsError::Viewer("classeur Excel illisible".into()))?;
    let rels = doc.rels("/xl/workbook.xml");
    let sheets: Vec<(String, Option<String>)> = wb
        .child("sheets")
        .map(|s| {
            s.children_named("sheet")
                .take(MAX_PAGES)
                .map(|sh| {
                    let mut name = sh.attr("name").unwrap_or("?").to_string();
                    if matches!(sh.attr("state"), Some("hidden" | "veryHidden")) {
                        name.push_str(" [hidden]");
                    }
                    (name, sh.rel_id().and_then(|id| rels.get(id).cloned()))
                })
                .collect()
        })
        .unwrap_or_default();
    if sheets.is_empty() {
        return Err(ForensicsError::Viewer("classeur sans feuille".into()));
    }
    let page = (page as usize).min(sheets.len() - 1);
    let shared = shared_strings(doc);
    let dates = DateStyles::new(doc, &wb);
    let rows = sheets[page]
        .1
        .as_deref()
        .and_then(|p| doc.xml(p))
        .map(|s| sheet_rows(doc, &s, &shared, &dates))
        .unwrap_or_default();
    let content = ViewerContent::Sheet {
        properties: ooxml_properties(doc),
        sheet_names: sheets.iter().map(|(n, _)| n.clone()).collect(),
        rows,
    };
    Ok(ViewerOutput::content(
        "office",
        content,
        page as u32,
        sheets.len() as u32,
        Vec::new(),
    ))
}

fn shared_strings(doc: &Package) -> Vec<String> {
    let Some(root) = doc.xml("/xl/sharedStrings.xml") else {
        return Vec::new();
    };
    root.children_named("si").map(rich_text).collect()
}

/// A string item's text: its `t`, or its runs' (phonetic guides left out).
fn rich_text(si: &El) -> String {
    let mut s = String::new();
    for c in si.elements() {
        match c.name.as_str() {
            "t" => s.push_str(&c.text()),
            "r" => {
                if let Some(t) = c.child("t") {
                    s.push_str(&t.text());
                }
            }
            _ => {}
        }
    }
    s
}

fn sheet_rows(
    doc: &Package,
    sheet: &El,
    shared: &[String],
    dates: &DateStyles,
) -> Vec<Vec<String>> {
    let Some(data) = sheet.child("sheetData") else {
        return Vec::new();
    };
    let mut grid: Vec<Vec<String>> = Vec::new();
    let mut truncated = false;
    let mut text_bytes = 0usize;
    let mut next_row = 0usize;
    for row in data.children_named("row") {
        let r = row
            .attr("r")
            .and_then(|v| v.parse::<usize>().ok())
            .map(|v| v.saturating_sub(1))
            .unwrap_or(next_row);
        next_row = r + 1;
        if r >= MAX_ROWS {
            truncated = true;
            break;
        }
        let mut next_col = 0usize;
        for c in row.children_named("c") {
            let col = c.attr("r").and_then(column_of).unwrap_or(next_col);
            next_col = col + 1;
            if col >= MAX_COLS {
                truncated = true;
                continue;
            }
            let v = c.child("v").map(|v| v.text());
            let value = match c.attr("t") {
                Some("s") => v
                    .and_then(|i| i.trim().parse::<usize>().ok())
                    .and_then(|i| shared.get(i).cloned())
                    .unwrap_or_default(),
                Some("b") => match v.as_deref().map(str::trim) {
                    Some("1") => "TRUE".into(),
                    Some("0") => "FALSE".into(),
                    _ => String::new(),
                },
                Some("inlineStr") => c.child("is").map(rich_text).unwrap_or_default(),
                // A number: shown as a date when its style is a date format.
                None | Some("n") => {
                    let raw = v.unwrap_or_default();
                    c.attr("s")
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|&s| dates.styles.get(s).copied().unwrap_or(false))
                        .and_then(|_| raw.trim().parse::<f64>().ok())
                        .and_then(|n| excel_date(n, dates.date1904))
                        .unwrap_or(raw)
                }
                _ => v.unwrap_or_default(),
            };
            if value.is_empty() {
                continue;
            }
            // One large shared string named by every cell is copied each
            // time: the sheet's text, all of it, within a budget.
            text_bytes += value.len();
            if text_bytes > MAX_SHEET_TEXT {
                truncated = true;
                break;
            }
            if grid.len() <= r {
                grid.resize(r + 1, Vec::new());
            }
            if grid[r].len() <= col {
                grid[r].resize(col + 1, String::new());
            }
            grid[r][col] = value;
        }
    }
    if truncated {
        doc.note(ViewerNote::Truncated);
    }
    grid
}

/// Which cell styles of a workbook show dates (`xf` index -> bool), from
/// its number formats, and its date system.
struct DateStyles {
    styles: Vec<bool>,
    date1904: bool,
}

impl DateStyles {
    fn new(doc: &Package, workbook: &El) -> DateStyles {
        let date1904 = workbook
            .child("workbookPr")
            .and_then(|p| p.attr("date1904"))
            .is_some_and(|v| matches!(v, "1" | "true"));
        let mut styles = Vec::new();
        if let Some(root) = doc.xml("/xl/styles.xml") {
            let codes: HashMap<u32, String> = root
                .child("numFmts")
                .map(|f| {
                    f.children_named("numFmt")
                        .filter_map(|n| {
                            Some((
                                n.attr("numFmtId")?.parse().ok()?,
                                n.attr("formatCode")?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(xfs) = root.child("cellXfs") {
                styles = xfs
                    .children_named("xf")
                    .map(|xf| {
                        let id = xf
                            .attr("numFmtId")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        is_date_format(id, codes.get(&id).map(String::as_str))
                    })
                    .collect();
            }
        }
        DateStyles { styles, date1904 }
    }
}

/// The column (from 0) of a cell reference (`"C5"` -> 2).
fn column_of(reference: &str) -> Option<usize> {
    let letters: String = reference
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if letters.is_empty() || letters.len() > 3 {
        return None;
    }
    Some(
        letters.bytes().fold(0usize, |n, b| {
            n * 26 + (b.to_ascii_uppercase() - b'A' + 1) as usize
        }) - 1,
    )
}

// --- PowerPoint ---------------------------------------------------------------

fn pptx(doc: &Package, page: u32) -> Result<ViewerOutput, ForensicsError> {
    let pres = doc
        .xml("/ppt/presentation.xml")
        .ok_or_else(|| ForensicsError::Viewer("présentation illisible".into()))?;
    let rels = doc.rels("/ppt/presentation.xml");
    let slides: Vec<String> = pres
        .child("sldIdLst")
        .map(|l| {
            l.children_named("sldId")
                .take(MAX_PAGES)
                .filter_map(|s| s.rel_id().and_then(|id| rels.get(id).cloned()))
                .collect()
        })
        .unwrap_or_default();
    if slides.is_empty() {
        return Err(ForensicsError::Viewer(
            "présentation sans diapositive".into(),
        ));
    }
    let page = (page as usize).min(slides.len() - 1);
    let path = &slides[page];
    let mut blocks = Vec::new();
    if let Some(slide) = doc.xml(path) {
        drawing_blocks(&slide, &mut blocks);
    }
    // The slide's speaker notes.
    if let Some(notes_path) = doc
        .rels(path)
        .values()
        .find(|t| t.contains("/notesSlide"))
        .cloned()
    {
        if let Some(notes) = doc.xml(&notes_path) {
            let mut inner = Vec::new();
            drawing_blocks(&notes, &mut inner);
            // The notes page repeats the slide number: only real text.
            inner.retain(|b| !matches!(b, Block::Paragraph { runs } if runs.iter().all(|r| r.text.trim().chars().all(|c| c.is_ascii_digit()))));
            if !inner.is_empty() {
                blocks.push(Block::Section {
                    title: "notes".into(),
                });
                blocks.append(&mut inner);
            }
        }
    }
    let content = ViewerContent::Document {
        properties: ooxml_properties(doc),
        blocks,
        page_labels: Vec::new(),
    };
    Ok(ViewerOutput::content(
        "office",
        content,
        page as u32,
        slides.len() as u32,
        Vec::new(),
    ))
}

/// A slide's text, shape by shape: a title placeholder's paragraphs as a
/// heading, tables as tables.
fn drawing_blocks(root: &El, out: &mut Vec<Block>) {
    for e in root.elements() {
        match e.name.as_str() {
            "sp" => {
                let title = e
                    .find("ph")
                    .and_then(|ph| ph.attr("type"))
                    .is_some_and(|t| t == "title" || t == "ctrTitle");
                if let Some(body) = e.child("txBody") {
                    for p in body.children_named("p") {
                        let runs = merge_runs(drawing_runs(p));
                        if runs.iter().all(|r| r.text.trim().is_empty()) {
                            continue;
                        }
                        out.push(if title {
                            Block::Heading { level: 1, runs }
                        } else {
                            Block::Paragraph { runs }
                        });
                    }
                }
            }
            "graphicFrame" => {
                if let Some(tbl) = e.find("tbl") {
                    let rows = tbl
                        .children_named("tr")
                        .map(|tr| {
                            tr.children_named("tc")
                                .map(|tc| {
                                    let mut ps = Vec::new();
                                    tc.find_all("p", &mut ps);
                                    ps.iter()
                                        .map(|p| runs_text(&drawing_runs(p)))
                                        .collect::<Vec<_>>()
                                        .join("\n")
                                })
                                .collect()
                        })
                        .collect();
                    out.push(Block::Table { rows });
                }
            }
            _ => drawing_blocks(e, out),
        }
    }
}

fn drawing_runs(p: &El) -> Vec<Run> {
    let mut out = Vec::new();
    for c in p.elements() {
        match c.name.as_str() {
            "r" | "fld" => {
                let rpr = c.child("rPr");
                let flag = |n: &str| {
                    rpr.and_then(|r| r.attr(n))
                        .is_some_and(|v| v == "1" || v == "true")
                };
                out.push(Run {
                    text: c.child("t").map(|t| t.text()).unwrap_or_default(),
                    bold: flag("b"),
                    italic: flag("i"),
                    underline: rpr.and_then(|r| r.attr("u")).is_some_and(|u| u != "none"),
                    ..Default::default()
                });
            }
            "br" => out.push(Run {
                text: "\n".into(),
                ..Default::default()
            }),
            _ => {}
        }
    }
    out
}

// --- OpenDocument ---------------------------------------------------------------

/// Bold, italic, underline of a style.
type Look = (bool, bool, bool);

/// What walking an OpenDocument body needs: its styles, its tracked
/// changes (a deletion's text is kept apart, in `text:tracked-changes`, and
/// marked in the flow where it was; an insertion is the text between two
/// marks), the comments met so far.
struct Odf {
    styles: HashMap<String, Look>,
    deletions: HashMap<String, String>,
    insertions: std::collections::HashSet<String>,
    inserting: std::cell::Cell<bool>,
    comments: std::cell::RefCell<Vec<Block>>,
    /// A table had more rows or columns with something in them than shown.
    truncated: std::cell::Cell<bool>,
}

impl Odf {
    fn new(content: &El, doc: &Package) -> Odf {
        let mut styles = HashMap::new();
        let mut add = |root: &El| {
            let mut found = Vec::new();
            root.find_all("style", &mut found);
            for s in found {
                let (Some(name), Some(tp)) = (s.attr("name"), s.child("text-properties")) else {
                    continue;
                };
                styles.insert(
                    name.to_string(),
                    (
                        tp.attr("font-weight").is_some_and(|w| {
                            w == "bold" || w.parse::<u32>().is_ok_and(|n| n >= 600)
                        }),
                        tp.attr("font-style")
                            .is_some_and(|s| s == "italic" || s == "oblique"),
                        tp.attr("text-underline-style").is_some_and(|u| u != "none"),
                    ),
                );
            }
        };
        add(content);
        if let Some(st) = doc.xml("/styles.xml") {
            add(&st);
        }
        let mut deletions = HashMap::new();
        let mut insertions = std::collections::HashSet::new();
        let mut regions = Vec::new();
        content.find_all("changed-region", &mut regions);
        for r in regions {
            let Some(id) = r.attr("id") else { continue };
            if let Some(del) = r.child("deletion") {
                let text: Vec<String> = del
                    .elements()
                    .filter(|e| e.name != "change-info")
                    .map(|e| collapse(&e.text()))
                    .collect();
                deletions.insert(id.to_string(), text.join(" "));
            } else if r.child("insertion").is_some() {
                insertions.insert(id.to_string());
            }
        }
        Odf {
            styles,
            deletions,
            insertions,
            inserting: std::cell::Cell::new(false),
            comments: std::cell::RefCell::new(Vec::new()),
            truncated: std::cell::Cell::new(false),
        }
    }

    /// What the reader is told: a table cut, when one was.
    fn notes(&self) -> Vec<ViewerNote> {
        if self.truncated.get() {
            vec![ViewerNote::Truncated]
        } else {
            Vec::new()
        }
    }

    fn look(&self, e: &El, default: Look) -> Look {
        e.attr("style-name")
            .and_then(|s| self.styles.get(s))
            .copied()
            .unwrap_or(default)
    }

    fn blocks(&self, parent: &El, out: &mut Vec<Block>) {
        for e in parent.elements() {
            if out.len() >= MAX_BLOCKS {
                return;
            }
            match e.name.as_str() {
                "h" => {
                    let level = e
                        .attr("outline-level")
                        .and_then(|l| l.parse::<u8>().ok())
                        .unwrap_or(1)
                        .clamp(1, 9);
                    let runs = merge_runs(self.runs(e, Look::default()));
                    out.push(Block::Heading { level, runs });
                }
                "p" => {
                    let runs = merge_runs(self.runs(e, self.look(e, Look::default())));
                    out.push(Block::Paragraph { runs });
                }
                "table" => out.push(Block::Table {
                    rows: self.table_rows(e),
                }),
                "list" | "list-item" | "list-header" | "section" | "index-body"
                | "table-of-content" | "alphabetical-index" | "illustration-index" | "frame"
                | "text-box" | "g" => self.blocks(e, out),
                // Kept apart, shown where marked (`runs`).
                "tracked-changes" => {}
                _ => {}
            }
        }
    }

    fn runs(&self, e: &El, look: Look) -> Vec<Run> {
        let mut out = Vec::new();
        let run = |text: String, look: Look| Run {
            text,
            bold: look.0,
            italic: look.1,
            underline: look.2,
            inserted: self.inserting.get(),
            ..Default::default()
        };
        for n in &e.children {
            match n {
                Node::Text(t) => out.push(run(collapse(t), look)),
                Node::El(c) => match c.name.as_str() {
                    "span" | "a" => out.extend(self.runs(c, self.look(c, look))),
                    "s" => {
                        let n = c
                            .attr("c")
                            .and_then(|n| n.parse::<usize>().ok())
                            .unwrap_or(1)
                            .min(1000);
                        out.push(run(" ".repeat(n), look));
                    }
                    "tab" => out.push(run("\t".into(), look)),
                    "line-break" => out.push(run("\n".into(), look)),
                    // A deletion's mark: its text, struck through, here.
                    "change" => {
                        if let Some(text) =
                            c.attr("change-id").and_then(|id| self.deletions.get(id))
                        {
                            out.push(Run {
                                text: text.clone(),
                                deleted: true,
                                ..Default::default()
                            });
                        }
                    }
                    "change-start" | "change-end" => {
                        if c.attr("change-id")
                            .is_some_and(|id| self.insertions.contains(id))
                        {
                            self.inserting.set(c.name == "change-start");
                        }
                    }
                    "annotation" => {
                        let who = c.child("creator").map(|e| e.text()).unwrap_or_default();
                        let when = c.child("date").map(|e| e.text()).unwrap_or_default();
                        let text: Vec<String> =
                            c.children_named("p").map(|p| collapse(&p.text())).collect();
                        self.comments.borrow_mut().push(Block::Paragraph {
                            runs: vec![
                                Run {
                                    text: format!("{who} ({when}) : "),
                                    bold: true,
                                    ..Default::default()
                                },
                                Run {
                                    text: text.join(" "),
                                    ..Default::default()
                                },
                            ],
                        });
                    }
                    "note" => {
                        // A footnote: its body inline, in brackets.
                        let body = c
                            .child("note-body")
                            .map(|b| collapse(&b.text()))
                            .unwrap_or_default();
                        out.push(run(format!(" [{}]", body.trim()), look));
                    }
                    "bookmark" | "bookmark-start" | "bookmark-end" | "soft-page-break"
                    | "annotation-end" => {}
                    _ => out.extend(self.runs(c, look)),
                },
            }
        }
        out
    }

    /// A table's rows, repeated rows and columns expanded (bounded).
    fn table_rows(&self, table: &El) -> Vec<Vec<String>> {
        let mut text_bytes = 0usize;
        let mut rows = Vec::new();
        let mut row_els = Vec::new();
        collect_rows(table, &mut row_els);
        for (index, tr) in row_els.iter().enumerate() {
            let repeat = tr
                .attr("number-rows-repeated")
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(1);
            let mut cells = Vec::new();
            for tc in tr
                .elements()
                .filter(|c| c.name == "table-cell" || c.name == "covered-table-cell")
            {
                let n = tc
                    .attr("number-columns-repeated")
                    .and_then(|n| n.parse::<usize>().ok())
                    .unwrap_or(1);
                let text = tc
                    .children_named("p")
                    .map(|p| runs_text(&self.runs(p, Look::default())))
                    .collect::<Vec<_>>()
                    .join("\n");
                let room = MAX_COLS.saturating_sub(cells.len());
                if n > room && !text.is_empty() {
                    self.truncated.set(true);
                }
                // Repeated cells and rows copy their text: within one budget.
                let copies = n.min(room);
                text_bytes += text.len().saturating_mul(copies);
                if text_bytes > MAX_SHEET_TEXT {
                    self.truncated.set(true);
                    break;
                }
                for _ in 0..copies {
                    cells.push(text.clone());
                }
            }
            // Trailing empty cells (formatted-but-empty columns).
            while cells.last().is_some_and(|c: &String| c.is_empty()) {
                cells.pop();
            }
            let room = MAX_ROWS.saturating_sub(rows.len());
            if repeat > room && !cells.is_empty() {
                self.truncated.set(true);
            }
            let row_text: usize = cells.iter().map(String::len).sum();
            // How many more copies of this row's text the budget takes (any
            // number for an empty row).
            let left = MAX_SHEET_TEXT
                .saturating_sub(text_bytes)
                .checked_div(row_text)
                .unwrap_or(usize::MAX);
            if repeat > left {
                self.truncated.set(true);
            }
            let repeat = repeat.min(left);
            text_bytes += row_text.saturating_mul(repeat.min(room));
            for _ in 0..repeat.min(room) {
                rows.push(cells.clone());
            }
            if rows.len() >= MAX_ROWS {
                // Rows left out: said, when one of them holds text.
                if row_els[index + 1..].iter().any(|tr| {
                    let mut ps = Vec::new();
                    tr.find_all("p", &mut ps);
                    ps.iter()
                        .any(|p| !runs_text(&self.runs(p, Look::default())).is_empty())
                }) {
                    self.truncated.set(true);
                }
                break;
            }
        }
        while rows.last().is_some_and(|r: &Vec<String>| r.is_empty()) {
            rows.pop();
        }
        rows
    }

    fn take_comments(&self, blocks: &mut Vec<Block>) {
        let mut comments = self.comments.take();
        if !comments.is_empty() {
            blocks.push(Block::Section {
                title: "comments".into(),
            });
            blocks.append(&mut comments);
        }
    }
}

fn collect_rows<'a>(e: &'a El, out: &mut Vec<&'a El>) {
    for c in e.elements() {
        match c.name.as_str() {
            "table-row" => out.push(c),
            "table-rows" | "table-header-rows" | "table-row-group" => collect_rows(c, out),
            _ => {}
        }
    }
}

fn odf_content(doc: &Package, what: &str) -> Result<El, ForensicsError> {
    doc.xml("/content.xml")
        .ok_or_else(|| ForensicsError::Viewer(format!("{what} OpenDocument illisible")))
}

fn odf_text(doc: &Package) -> Result<ViewerOutput, ForensicsError> {
    let content = odf_content(doc, "document")?;
    let odf = Odf::new(&content, doc);
    let mut blocks = Vec::new();
    if let Some(text) = content.find("text") {
        odf.blocks(text, &mut blocks);
    }
    odf.take_comments(&mut blocks);
    cap_blocks(doc, &mut blocks);
    let content = ViewerContent::Document {
        properties: odf_properties(doc),
        blocks,
        page_labels: Vec::new(),
    };
    Ok(ViewerOutput::content("office", content, 0, 1, odf.notes()))
}

fn odf_sheet(doc: &Package, page: u32) -> Result<ViewerOutput, ForensicsError> {
    let content = odf_content(doc, "classeur")?;
    let odf = Odf::new(&content, doc);
    // Table styles that hide their sheet (`table:display="false"`).
    let mut hidden_styles = std::collections::HashSet::new();
    let mut styles = Vec::new();
    content.find_all("style", &mut styles);
    for s in styles {
        if s.child("table-properties").and_then(|p| p.attr("display")) == Some("false") {
            if let Some(n) = s.attr("name") {
                hidden_styles.insert(n.to_string());
            }
        }
    }
    let tables: Vec<&El> = content
        .find("spreadsheet")
        .map(|s| s.children_named("table").take(MAX_PAGES).collect())
        .unwrap_or_default();
    if tables.is_empty() {
        return Err(ForensicsError::Viewer("classeur sans feuille".into()));
    }
    let page = (page as usize).min(tables.len() - 1);
    let content = ViewerContent::Sheet {
        properties: odf_properties(doc),
        sheet_names: tables
            .iter()
            .map(|t| {
                let mut name = t.attr("name").unwrap_or("?").to_string();
                if t.attr("style-name")
                    .is_some_and(|s| hidden_styles.contains(s))
                {
                    name.push_str(" [hidden]");
                }
                name
            })
            .collect(),
        rows: odf.table_rows(tables[page]),
    };
    Ok(ViewerOutput::content(
        "office",
        content,
        page as u32,
        tables.len() as u32,
        odf.notes(),
    ))
}

fn odf_slides(doc: &Package, page: u32) -> Result<ViewerOutput, ForensicsError> {
    let content = odf_content(doc, "présentation")?;
    let odf = Odf::new(&content, doc);
    let pages: Vec<&El> = content
        .find("presentation")
        .map(|p| p.children_named("page").take(MAX_PAGES).collect())
        .unwrap_or_default();
    if pages.is_empty() {
        return Err(ForensicsError::Viewer(
            "présentation sans diapositive".into(),
        ));
    }
    let page = (page as usize).min(pages.len() - 1);
    let slide = pages[page];
    let mut blocks = Vec::new();
    for frame in slide.children_named("frame") {
        let title = matches!(frame.attr("class"), Some("title"));
        let mut inner = Vec::new();
        odf.blocks(frame, &mut inner);
        for b in inner {
            match b {
                Block::Paragraph { runs } if title => {
                    blocks.push(Block::Heading { level: 1, runs })
                }
                b => blocks.push(b),
            }
        }
    }
    if let Some(notes) = slide.child("notes") {
        let mut inner = Vec::new();
        for frame in notes.children_named("frame") {
            // The notes frame (some writers leave its class out); never the
            // slide's thumbnail.
            if matches!(frame.attr("class"), None | Some("notes")) {
                odf.blocks(frame, &mut inner);
            }
        }
        if !inner.is_empty() {
            blocks.push(Block::Section {
                title: "notes".into(),
            });
            blocks.append(&mut inner);
        }
    }
    odf.take_comments(&mut blocks);
    let content = ViewerContent::Document {
        properties: odf_properties(doc),
        blocks,
        page_labels: pages
            .iter()
            .map(|p| p.attr("name").unwrap_or("").to_string())
            .collect(),
    };
    Ok(ViewerOutput::content(
        "office",
        content,
        page as u32,
        pages.len() as u32,
        Vec::new(),
    ))
}

// --- Helpers ------------------------------------------------------------------

/// XML's whitespace collapsing, as OpenDocument text applies it.
pub(super) fn collapse(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            if !space {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    out
}

/// Neighbouring runs of the same formatting joined.
pub(super) fn merge_runs(runs: Vec<Run>) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    for r in runs {
        if r.text.is_empty() {
            continue;
        }
        match out.last_mut() {
            Some(last)
                if last.bold == r.bold
                    && last.italic == r.italic
                    && last.underline == r.underline
                    && last.deleted == r.deleted
                    && last.inserted == r.inserted =>
            {
                last.text.push_str(&r.text)
            }
            _ => out.push(r),
        }
    }
    out
}

pub(super) fn runs_text(runs: &[Run]) -> String {
    runs.iter().map(|r| r.text.as_str()).collect()
}

/// The plain text of blocks (a table cell's), paragraph by line.
fn blocks_text(blocks: &[Block]) -> String {
    blocks
        .iter()
        .filter_map(|b| match b {
            Block::Paragraph { runs } | Block::Heading { runs, .. } => Some(runs_text(runs)),
            Block::Table { rows } => Some(
                rows.iter()
                    .map(|r| r.join(" | "))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `prefix` before the first text of `blocks` (a footnote's number, a
/// comment's author).
pub(super) fn prefix_first(blocks: &mut [Block], prefix: &str) {
    for b in blocks.iter_mut() {
        if let Block::Paragraph { runs } | Block::Heading { runs, .. } = b {
            runs.insert(
                0,
                Run {
                    text: prefix.to_string(),
                    bold: true,
                    ..Default::default()
                },
            );
            return;
        }
    }
}

fn cap_blocks(doc: &Package, blocks: &mut Vec<Block>) {
    if blocks.len() > MAX_BLOCKS {
        blocks.truncate(MAX_BLOCKS);
        doc.note(ViewerNote::Truncated);
    }
}

#[cfg(test)]
mod tests;
