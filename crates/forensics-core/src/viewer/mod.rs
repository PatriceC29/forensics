//! File viewer (spec §12, phase 7): what the "Aperçu" tab shows of a file.
//!
//! A [`ViewerRegistry`] holds [`ViewerProvider`]s, each recognizing the
//! content it can show (by its bytes, the name only as a hint) and rendering
//! it -- the same "first that recognizes it wins" shape as
//! `filesystem::FileSystemRegistry`, so a provider can be added, replaced or
//! complemented (another engine, later) without touching its callers.
//!
//! **Everything is decoded here, never by the platform**: a provider hands
//! back a rendering the application produced itself (a PNG for an image), so
//! the result is the same on every OS and the evidence's bytes never reach
//! the web view's own decoders. **A damaged file never takes the
//! application down**: reads are bounded, every allocation sized by the file
//! is capped, a provider's panic is caught, and what can be shown of a
//! damaged file is shown (`ViewerNote::Partial`) rather than nothing.
//!
//! A rendering is either a picture (`data`, a PNG the application drew) or
//! **structured content** ([`ViewerContent`]: text, a document, a sheet, an
//! archive's listing) decoded here and sent as data -- the web view only
//! lays it out as escaped text, never interprets the file itself.

mod codepage;
pub(crate) use codepage::decode as decode_codepage;
pub mod access;
pub mod dbf;
pub mod evtx;
pub mod images;
pub mod jumplist;
pub mod listing;
pub mod lnk;
pub mod lotus;
pub mod media;
pub mod office;
pub mod oldoffice;
pub mod pgp;
pub mod plist;
pub mod prefetch;
pub mod recycle;
pub mod registry;
pub mod rtf;
pub mod sqlite;
pub mod sqlite_log;
pub mod staroffice;
pub mod swf;
#[cfg(test)]
pub(crate) mod testing;
pub mod text;
pub mod wordperfect;
pub mod works;
pub(crate) mod xml;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use serde::Serialize;

use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// Bytes read to recognize a file's content.
const HEAD_LEN: usize = 64 * 1024;

pub trait ViewerProvider: Send + Sync {
    /// Its name, for the record (`"image"`).
    fn name(&self) -> &'static str;
    /// Whether it can show a file starting with `head`, named `name`.
    fn accepts(&self, head: &[u8], name: &str) -> bool;
    /// Its rendering with `options` (a document's page...), or `None` when,
    /// having looked closer, it can't show this file after all: the next
    /// provider then gets it.
    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError>;
}

/// What the reader asked for.
#[derive(Debug, Clone, Default)]
pub struct ViewOptions {
    /// The page (from 0) of a document, the sheet of a workbook, the slide.
    pub page: u32,
    /// Text: decode with this encoding (WHATWG label) rather than the
    /// detected one.
    pub encoding: Option<String>,
    /// The files beside the one viewed, when it is one of a volume: a
    /// database's write-ahead log, a registry hive's transaction logs.
    pub siblings: Siblings,
}

type SiblingOpener = Arc<dyn Fn(&str) -> Option<Arc<dyn DataSource>> + Send + Sync>;

/// What a viewer may open beside the file it shows (read only): a name in the
/// file's own folder, or -- starting with `/` -- a path of its volume. Nothing
/// when the file is not one of a volume.
#[derive(Clone, Default)]
pub struct Siblings(Option<SiblingOpener>);

impl Siblings {
    pub fn new(open: impl Fn(&str) -> Option<Arc<dyn DataSource>> + Send + Sync + 'static) -> Self {
        Siblings(Some(Arc::new(open)))
    }

    pub fn open(&self, name: &str) -> Option<Arc<dyn DataSource>> {
        self.0.as_ref().and_then(|f| f(name))
    }
}

impl std::fmt::Debug for Siblings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Siblings(..)"
        } else {
            "Siblings(none)"
        })
    }
}

/// Structured content: what a rendering is when it isn't a picture.
/// An entry of a database's list: `kind` is `schema`, `table` or `view`.
#[derive(Debug, Clone, Serialize)]
pub struct DatabaseObject {
    pub name: String,
    pub kind: &'static str,
    /// A table with no row at all: none that is there, none that was deleted and
    /// recovered. The list shows it apart (grey).
    pub empty: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ViewerContent {
    /// Text, decoded with `encoding` (detected or asked for); `syntax` names
    /// a format the view colors (`json`, `xml`); `reformatted`: laid out
    /// again (a one-line JSON), not as stored.
    #[serde(rename_all = "camelCase")]
    Text {
        text: String,
        encoding: String,
        detected: bool,
        syntax: Option<&'static str>,
        reformatted: bool,
    },
    /// A binary file's readable strings (`strings`): ASCII and UTF-16LE
    /// runs of at least four characters, by offset.
    Strings { strings: Vec<FoundString> },
    /// A word-processing document or a presentation's slide: its
    /// properties (author, dates...) and its blocks.
    Document {
        properties: Vec<(String, String)>,
        blocks: Vec<Block>,
        /// The pages' names (slides), empty for a single page.
        #[serde(rename = "pageLabels")]
        page_labels: Vec<String>,
    },
    /// One sheet of a workbook (`page`): its cells by row.
    Sheet {
        properties: Vec<(String, String)>,
        #[serde(rename = "sheetNames")]
        sheet_names: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    /// A database: its objects (the schema, then the tables and the views) in a
    /// list, and the rows of the one at `page`.
    Database {
        objects: Vec<DatabaseObject>,
        rows: Vec<Vec<String>>,
        /// The index in `rows` of the first row that was deleted and recovered
        /// (they run to the end, bar a closing `…` note); `None` when there are none.
        #[serde(rename = "deletedFrom")]
        deleted_from: Option<usize>,
        /// What the view says of those rows (how many, where they were found),
        /// shown beside the filter, never among the rows; `None` with them.
        #[serde(rename = "deletedNote")]
        deleted_note: Option<String>,
        /// The columns of the page that are the view's own (the rowid, the frame a row
        /// came from, how it was recovered), not columns of the table: the interface
        /// draws them apart.
        #[serde(rename = "derivedColumns")]
        derived_columns: Vec<usize>,
    },
    /// An archive's entries.
    Listing { entries: Vec<ListingEntry> },
    /// An audio or video file's metadata by group (`general`, `video:1`,
    /// `audio:1`, `tags`, `location`): `(group, [(code, value)])`, the
    /// codes translated by the view.
    Properties {
        groups: Vec<(String, Vec<(String, String)>)>,
    },
    /// A property list (XML or binary) as a tree, every value decoded: dates,
    /// the data that is itself a property list, an archive or a bookmark.
    Plist {
        /// `xml` or `binary`.
        format: &'static str,
        /// An `NSKeyedArchiver` archive, laid out as the objects it archives.
        archived: bool,
        /// Nodes of the tree (cut when too many).
        nodes: usize,
        root: plist::Node,
    },
    /// A registry hive, browsed like Regedit: only its description travels
    /// here; the keys and values are fetched as the reader opens them
    /// (`registry::list_key`).
    #[serde(rename_all = "camelCase")]
    Registry {
        hive_name: String,
        last_written: Option<String>,
        version: String,
        /// The hive was being written: what its transaction logs hold is
        /// not in what is shown.
        dirty: bool,
        /// Transaction log entries applied to it (`0`: none found, or none
        /// that continued the file) -- only for a dirty hive.
        logs_applied: usize,
        root: registry::KeyInfo,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct FoundString {
    pub offset: u64,
    pub text: String,
    /// UTF-16LE (else ASCII).
    pub wide: bool,
}

/// A document's block.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Block {
    Heading {
        level: u8,
        runs: Vec<Run>,
    },
    Paragraph {
        runs: Vec<Run>,
    },
    /// A table's cells, row by row, each its text.
    Table {
        rows: Vec<Vec<String>>,
    },
    /// The start of a part: a slide, the comments, the notes...
    Section {
        title: String,
    },
    PageBreak,
}

/// A stretch of text with one formatting.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub text: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub bold: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub italic: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub underline: bool,
    /// Tracked change: deleted text (still in the file).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
    /// Tracked change: inserted text.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub inserted: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListingEntry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<String>,
    /// What `modified` means: a ZIP's DOS date is local, its extended one UTC.
    pub time_basis: crate::filesystem::TimeBasis,
    pub attributes: Vec<&'static str>,
}

/// A rendering: `data` in `mime_type` (a PNG for every image), with what
/// the reader should know about it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewerOutput {
    pub viewer: &'static str,
    pub mime_type: String,
    #[serde(skip)]
    pub data: Vec<u8>,
    /// The rendering's own size (after any reduction).
    pub width: u32,
    pub height: u32,
    /// The picture's size in the file, when the rendering is smaller.
    pub original_width: u32,
    pub original_height: u32,
    /// The page shown (from 0) and how many the document has (1 for a
    /// picture).
    pub page: u32,
    pub pages: u32,
    pub notes: Vec<ViewerNote>,
    /// Structured content, instead of a picture in `data`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<ViewerContent>,
}

impl ViewerOutput {
    /// A structured rendering (no picture), `pages` long.
    pub fn content(
        viewer: &'static str,
        content: ViewerContent,
        page: u32,
        pages: u32,
        notes: Vec<ViewerNote>,
    ) -> ViewerOutput {
        ViewerOutput {
            viewer,
            mime_type: "application/json".into(),
            data: Vec::new(),
            width: 0,
            height: 0,
            original_width: 0,
            original_height: 0,
            page,
            pages,
            notes,
            content: Some(content),
        }
    }
}

/// Something about a rendering the reader must be told -- translated in
/// the UI (`viewer.note.<kind>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ViewerNote {
    /// Damaged or truncated: what could be decoded is shown, the rest is
    /// blank.
    Partial,
    /// Parts of the file could not be read from the source (bad sectors).
    Unreadable,
    /// Not the picture itself but a preview stored in the file (a camera
    /// RAW's JPEG, a Photoshop or Illustrator thumbnail).
    EmbeddedPreview { from: &'static str },
    /// Reduced to fit (`ViewerOutput::original_*` is the real size).
    Reduced,
    /// One of several pictures the file holds (an icon's sizes, an
    /// animation's frames): the largest, or the first.
    OneOfSeveral { count: u32 },
    /// An icon whose largest sizes could not be decoded (JPEG 2000): a smaller
    /// one is shown.
    LargerSizesNotDecoded,
    /// An animation, played (its `count` frames).
    Animated { count: u32 },
    /// Only the file's first bytes were read (`MAX_INPUT`).
    Truncated,
    /// Text set in fonts the file doesn't embed isn't drawn (no platform
    /// fonts are used, and no stand-in has its characters).
    MissingFonts,
    /// Text set in fonts the file doesn't embed is drawn with the
    /// application's own stand-ins: the shapes differ from the original.
    SubstitutedFonts,
    /// Encrypted (a password-protected Office document): no password of the
    /// case opens it, or its encryption isn't handled.
    Encrypted,
    /// A password-protected document, opened with a password of the case.
    Decrypted,
}

pub struct ViewerRegistry {
    providers: Vec<Box<dyn ViewerProvider>>,
}

impl ViewerRegistry {
    pub fn with_defaults() -> Self {
        Self {
            // The text viewer last: it shows anything (a binary file as
            // its strings).
            providers: vec![
                Box::new(images::ImageViewer),
                // By name: before the OLE2 readers, which would look into it.
                Box::new(jumplist::JumpListViewer),
                Box::new(office::OfficeViewer),
                Box::new(rtf::RtfViewer),
                Box::new(works::WorksViewer),
                Box::new(staroffice::StarOfficeViewer),
                Box::new(wordperfect::WordPerfectViewer),
                Box::new(oldoffice::OldOfficeViewer),
                Box::new(listing::ListingViewer),
                Box::new(media::MediaViewer),
                Box::new(lnk::LnkViewer),
                Box::new(prefetch::PrefetchViewer),
                Box::new(recycle::RecycleViewer),
                Box::new(swf::SwfViewer),
                Box::new(registry::RegistryViewer),
                Box::new(evtx::EvtxViewer),
                Box::new(dbf::DbfViewer),
                Box::new(lotus::LotusViewer),
                Box::new(sqlite::SqliteViewer),
                Box::new(sqlite_log::SqliteWalViewer),
                Box::new(sqlite_log::SqliteJournalViewer),
                Box::new(access::AccessViewer),
                Box::new(pgp::PgpViewer),
                Box::new(plist::PlistViewer),
                Box::new(text::TextViewer),
            ],
        }
    }

    /// The rendering of `source` (a file named `name`) by the first
    /// provider that accepts it and doesn't decline it -- `None` when none
    /// does. A provider's panic is reported as an error, never propagated.
    pub fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let head = source.read_range(0..HEAD_LEN as u64).unwrap_or_default();
        for provider in self.providers.iter().filter(|p| p.accepts(&head, name)) {
            match catch_unwind(AssertUnwindSafe(|| provider.render(source, name, options))) {
                Ok(Ok(None)) => continue,
                Ok(result) => return result,
                Err(_) => {
                    return Err(ForensicsError::Viewer(format!(
                        "le viewer {} n'a pas pu traiter ce fichier",
                        provider.name()
                    )))
                }
            }
        }
        Ok(None)
    }
}

/// The viewers that draw a picture of a file (a thumbnail may ask them and
/// no other: the rest would read a whole binary to show its strings).
const PICTURE_VIEWERS: [&str; 2] = ["image", "media"];

impl ViewerRegistry {
    /// A picture standing for `source` (a file named `name`): the image or
    /// PDF page 0, a video's frame or an audio file's cover -- `None` for
    /// anything the viewers show as text or structure. A provider's panic is
    /// an error.
    pub fn picture(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let head = source.read_range(0..HEAD_LEN as u64).unwrap_or_default();
        for provider in self
            .providers
            .iter()
            .filter(|p| PICTURE_VIEWERS.contains(&p.name()) && p.accepts(&head, name))
        {
            let render = |page| {
                catch_unwind(AssertUnwindSafe(|| {
                    provider.render(
                        source,
                        name,
                        &ViewOptions {
                            page,
                            encoding: None,
                            ..Default::default()
                        },
                    )
                }))
                .unwrap_or_else(|_| {
                    Err(ForensicsError::Viewer(format!(
                        "le viewer {} n'a pas pu traiter ce fichier",
                        provider.name()
                    )))
                })
            };
            match render(0)? {
                Some(out) if out.content.is_none() && !out.data.is_empty() => return Ok(Some(out)),
                // A recording: its properties first, its picture the next page.
                Some(out) if out.pages > 1 => {
                    if let Some(p) = render(1)? {
                        if p.content.is_none() && !p.data.is_empty() {
                            return Ok(Some(p));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }
}

/// Viewers whose output is text worth indexing (documents, sheets, text);
/// the others show pictures, listings, structures the artefacts cover, or
/// the strings of binaries.
const INDEXED_VIEWERS: [&str; 9] = [
    "plist",
    "office",
    "rtf",
    "oldoffice",
    "works",
    "staroffice",
    "wordperfect",
    "dbf",
    "lotus",
];
/// A document (Office, PDF, worksheet...) is read for its text up to this
/// size; a plain text file is read in pieces, whatever its size.
const MAX_STRUCTURED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// A PDF is read whole for its text up to this size.
const MAX_PDF_BYTES: u64 = 512 * 1024 * 1024;
/// A scanned PDF page is rendered with this longest side for OCR: an A4 page
/// at about 300 dots per inch.
const OCR_PAGE_SIDE: f32 = 3500.0;
/// Pages of a PDF read at most.
const MAX_PDF_PAGES: u32 = 20_000;
/// Sheets of a workbook indexed at most.
const MAX_INDEXED_PAGES: u32 = 32;

impl ViewerRegistry {
    /// Hands `f` the text of a file for the full-text index, in pieces
    /// `(offset, text, seam)`: one for a document, a worksheet, a PDF or a
    /// short text file -- what the viewers read of it, deleted text and hidden
    /// sheets included, at most `max_chars` characters --, one per 4 MiB for a
    /// long plain text file (a log, a dump), however long, each starting with
    /// the `seam` last characters of the one before (`text::SEAM` at most,
    /// from a word's start: a word cut between two is whole in one). `f` returns `false` to
    /// stop. Returns whether the file had any text (a picture, a binary, an
    /// empty file, an encrypted PDF: no).
    pub fn index_pieces(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        max_chars: usize,
        f: &mut dyn FnMut(u64, String, usize) -> bool,
    ) -> bool {
        let head = source.read_range(0..HEAD_LEN as u64).unwrap_or_default();
        if source.len() <= MAX_STRUCTURED_BYTES {
            if let Some(text) = self.structured_text(source, name, &head, max_chars) {
                return !text.trim().is_empty() && {
                    f(0, text, 0);
                    true
                };
            }
        }
        // A binary is told from its start, middle and end: reading up to 4 MiB of each
        // one (the whole of a smaller one, its strings computed and dropped) to find it
        // has no text was 81 % of what indexing read on a real Windows volume -- and
        // every hash-named file of an iPhone backup is one. A file with text anywhere
        // in the three samples is read as before.
        if text::clearly_binary(source.as_ref(), &head) {
            return false;
        }
        // Plain text: the text viewer's view of a short file, pieces of a long one.
        if source.len() > text::PIECE {
            let Some(enc) = text::plain_encoding(source.as_ref()) else {
                return false;
            };
            let mut any = false;
            text::stream_text(source.as_ref(), enc, &mut |at, piece, seam| {
                if piece.trim().is_empty() {
                    return true;
                }
                any = true;
                f(at, piece.to_string(), seam)
            });
            return any;
        }
        let Some(text) = self.render_flat(&text::TextViewer, source, name, max_chars) else {
            return false;
        };
        !text.trim().is_empty() && {
            f(0, text, 0);
            true
        }
    }

    /// The piece of a plain text file that starts at `offset` (as
    /// [`Self::index_pieces`] cut it), for a result's excerpt. For any other
    /// file, its text.
    pub fn piece_text(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        offset: u64,
        max_chars: usize,
    ) -> Option<String> {
        if offset > 0 {
            let enc = text::plain_encoding(source.as_ref())?;
            return Some(text::text_piece(source.as_ref(), enc, offset));
        }
        let mut first = None;
        self.index_pieces(source, name, max_chars, &mut |_, t, _| {
            first = Some(t);
            false
        });
        first
    }

    /// The whole text of a short file (see [`Self::index_pieces`]).
    pub fn indexable_text(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        max_chars: usize,
    ) -> Option<String> {
        self.piece_text(source, name, 0, max_chars)
    }

    /// Hands `f` the pictures of a file that may hold text only as a picture,
    /// for OCR: an image file (page 0), or each page of a PDF that draws a
    /// picture and has no text of its own (rendered at about 300 dots per
    /// inch). `f` returns `false` to stop. Returns whether there was one.
    pub fn ocr_pictures(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        f: &mut dyn FnMut(u32, crate::ocr::Gray) -> bool,
    ) -> bool {
        let head = source.read_range(0..HEAD_LEN as u64).unwrap_or_default();
        let mut any = false;
        if head.windows(5).take(1024).any(|w| w == b"%PDF-") {
            if source.len() > MAX_PDF_BYTES {
                return false;
            }
            let (bytes, _, _) = read_tolerant(source.as_ref(), MAX_PDF_BYTES);
            let Some(Ok(extracted)) = catch_unwind(AssertUnwindSafe(|| {
                images::pdf_text(&bytes, MAX_PDF_PAGES, 64 << 20)
            }))
            .ok() else {
                return false;
            };
            for page in extracted.picture_pages {
                let rendered = catch_unwind(AssertUnwindSafe(|| {
                    images::pdf_page_sized(&bytes, page, OCR_PAGE_SIDE)
                }));
                let Ok(Ok(r)) = rendered else { continue };
                let gray = r.image.to_luma8();
                any = true;
                let picture = crate::ocr::Gray {
                    width: gray.width(),
                    height: gray.height(),
                    dpi: 0,
                    pixels: gray.into_raw(),
                };
                if !f(page, picture) {
                    break;
                }
            }
            return any;
        }
        let picture = catch_unwind(AssertUnwindSafe(|| {
            images::ocr_picture(source.as_ref(), name)
        }))
        .ok()
        .flatten();
        if let Some(gray) = picture {
            let picture = crate::ocr::Gray {
                width: gray.width(),
                height: gray.height(),
                dpi: 0,
                pixels: gray.into_raw(),
            };
            f(0, picture);
            return true;
        }
        false
    }

    /// A PDF's text, or what the structured viewers (documents, worksheets)
    /// read; `None` when the file is neither.
    fn structured_text(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        head: &[u8],
        max_chars: usize,
    ) -> Option<String> {
        // A PDF: the text of its pages (the viewer shows its first page as a
        // picture; the pages are not rasterised here).
        if head.windows(5).take(1024).any(|w| w == b"%PDF-") && source.len() <= MAX_PDF_BYTES {
            let (bytes, _, _) = read_tolerant(source.as_ref(), MAX_PDF_BYTES);
            let extracted = catch_unwind(AssertUnwindSafe(|| {
                images::pdf_text(&bytes, MAX_PDF_PAGES, max_chars)
            }))
            .ok()?
            .ok()?;
            return Some(extracted.text);
        }
        let render = |p: &dyn ViewerProvider, page: u32| {
            catch_unwind(AssertUnwindSafe(|| {
                p.render(
                    source,
                    name,
                    &ViewOptions {
                        page,
                        encoding: None,
                        ..Default::default()
                    },
                )
            }))
            .ok()
            .and_then(Result::ok)
            .flatten()
        };
        // The first viewer that reads it: its first page, then the others.
        let (provider, first) = self
            .providers
            .iter()
            .filter(|p| {
                p.name() != "text" && INDEXED_VIEWERS.contains(&p.name()) && p.accepts(head, name)
            })
            .find_map(|p| render(p.as_ref(), 0).map(|o| (p, o)))?;
        let pages = first.pages.min(MAX_INDEXED_PAGES);
        let mut out = String::new();
        flatten(first.content.as_ref()?, &mut out, max_chars);
        for page in 1..pages {
            if out.len() >= max_chars {
                break;
            }
            if let Some(o) = render(provider.as_ref(), page) {
                if let Some(c) = &o.content {
                    flatten(c, &mut out, max_chars);
                }
            }
        }
        Some(out)
    }

    /// A provider's first page flattened to text.
    fn render_flat(
        &self,
        p: &dyn ViewerProvider,
        source: &Arc<dyn DataSource>,
        name: &str,
        max_chars: usize,
    ) -> Option<String> {
        let o = catch_unwind(AssertUnwindSafe(|| {
            p.render(source, name, &ViewOptions::default())
        }))
        .ok()?
        .ok()??;
        let mut out = String::new();
        flatten(o.content.as_ref()?, &mut out, max_chars);
        Some(out)
    }
}

/// `content` as plain text appended to `out`, up to `max` bytes.
fn flatten(content: &ViewerContent, out: &mut String, max: usize) {
    let line = |s: &str, out: &mut String| {
        if out.len() >= max || s.is_empty() {
            return;
        }
        let room = max - out.len();
        let mut end = s.len().min(room);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
        out.push('\n');
    };
    match content {
        ViewerContent::Text { text, .. } => line(text, out),
        ViewerContent::Document {
            properties, blocks, ..
        } => {
            for (k, v) in properties {
                if k != "Format" {
                    line(v, out);
                }
            }
            for b in blocks {
                match b {
                    Block::Heading { runs, .. } | Block::Paragraph { runs } => {
                        let text: String = runs.iter().map(|r| r.text.as_str()).collect();
                        line(&text, out);
                    }
                    Block::Table { rows } => {
                        for row in rows {
                            line(&row.join("\t"), out);
                        }
                    }
                    Block::Section { title } => line(title, out),
                    Block::PageBreak => {}
                }
            }
        }
        ViewerContent::Sheet { rows, .. } | ViewerContent::Database { rows, .. } => {
            for row in rows {
                line(&row.join("\t"), out);
            }
        }
        // The words of a property list: its keys and its text values, dates and
        // numbers, what data it holds that is text or a list itself.
        ViewerContent::Plist { root, .. } => {
            let mut words = Vec::new();
            root.words(&mut words, 0);
            for w in words {
                line(&w, out);
            }
        }
        _ => {}
    }
}

/// The bytes of `source` from `start` to `end`: an unreadable stretch is left
/// as zeros. Returns `(bytes, some were unreadable, false)`.
pub(crate) fn read_range_tolerant(
    source: &dyn DataSource,
    start: u64,
    end: u64,
) -> (Vec<u8>, bool, bool) {
    let end = end.min(source.len());
    let len = end.saturating_sub(start) as usize;
    let mut out = vec![0u8; len];
    let (mut filled, mut unreadable) = (0, false);
    while filled < len {
        match source.read_at(start + filled as u64, &mut out[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => {
                unreadable = true;
                break;
            }
        }
    }
    (out, unreadable, false)
}

/// `source`'s bytes, at most `cap` of them: an unreadable stretch (a bad
/// sector of the evidence) is left as zeros rather than failing the whole
/// read. Returns `(bytes, some were unreadable, cut at cap)`.
pub(crate) fn read_tolerant(source: &dyn DataSource, cap: u64) -> (Vec<u8>, bool, bool) {
    const CHUNK: u64 = 1024 * 1024;
    let len = source.len().min(cap);
    let mut out = vec![0u8; len as usize];
    let mut unreadable = false;
    let mut at = 0u64;
    while at < len {
        let end = (at + CHUNK).min(len);
        let buf = &mut out[at as usize..end as usize];
        let mut filled = 0;
        while filled < buf.len() {
            match source.read_at(at + filled as u64, &mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(_) => {
                    unreadable = true;
                    break;
                }
            }
        }
        at = end;
    }
    (out, unreadable, source.len() > cap)
}
