//! The HEIF container (ISO/IEC 23008-12 on ISO BMFF, ISO/IEC 14496-12) --
//! what both AVIF and HEIC pictures live in. Hand-written: the picture is
//! an *item* (`iinf`), its bytes located by `iloc` (in the file or in
//! `idat`), its properties (`ispe` size, `av1C`/`hvcC` decoder setup,
//! `colr`, `irot`/`imir`) attached by `ipma`; a large picture is a `grid`
//! item whose tiles are the items it references (`iref` `dimg`), an alpha
//! plane an `auxl` reference, a thumbnail a `thmb` one. Everything comes
//! from untrusted bytes: every offset is checked, every count capped.

use std::collections::HashMap;

/// Items, properties, extents... of one file at most.
const MAX_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Default)]
pub(super) struct Item {
    pub kind: [u8; 4],
    /// Where its data is: `(offset, length)` in the file, or in `idat`.
    extents: Vec<(u64, u64)>,
    in_idat: bool,
    /// Indexes into `Heif::properties` (1-based in the file, 0-based here).
    properties: Vec<usize>,
}

#[derive(Debug, Clone)]
pub(super) enum Property {
    /// `av1C`: its configuration OBUs (after the 4-byte header).
    Av1Config(Vec<u8>),
    /// `hvcC`: the parameter set NAL units it carries, and the size of
    /// the item's NAL length prefixes.
    HevcConfig {
        nals: Vec<Vec<u8>>,
        length_size: usize,
    },
    /// `colr` `nclx`: (primaries, transfer, matrix, full range).
    Color {
        matrix: u16,
        full_range: bool,
    },
    /// `irot`: counter-clockwise quarter turns.
    Rotation(u8),
    /// `imir`: 0 vertical axis (left-right flip), 1 horizontal (top-bottom).
    Mirror(u8),
    /// `auxC`: an auxiliary image's type (alpha, depth...).
    Auxiliary(String),
    Other,
}

#[derive(Debug, Default)]
pub(super) struct Heif {
    pub primary: u32,
    pub items: HashMap<u32, Item>,
    pub properties: Vec<Property>,
    /// `(reference type, from, to)`.
    pub references: Vec<([u8; 4], u32, Vec<u32>)>,
    idat: Vec<u8>,
}

pub(super) struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub(super) fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// A big-endian unsigned integer of `n` bytes (0, 4 or 8).
    fn uint(&mut self, n: usize) -> Option<u64> {
        let b = self.take(n)?;
        Some(b.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x)))
    }
    fn rest(&self) -> &'a [u8] {
        &self.b[self.at.min(self.b.len())..]
    }
    /// The next box: `(type, body)`.
    pub(super) fn next_box(&mut self) -> Option<([u8; 4], &'a [u8])> {
        let start = self.at;
        let size = u64::from(self.u32()?);
        let kind: [u8; 4] = self.take(4)?.try_into().ok()?;
        let size = match size {
            1 => self.uint(8)?,
            0 => (self.b.len() - start) as u64,
            s => s,
        };
        let header = self.at - start;
        let body_len = usize::try_from(size).ok()?.checked_sub(header)?;
        // A box running past the file's end is cut there (a truncated file
        // keeps what it has).
        let end = self.at.saturating_add(body_len).min(self.b.len());
        let body = &self.b[self.at..end];
        self.at = end;
        Some((kind, body))
    }
}

/// Splits a FullBox body into `(version, flags, rest)`.
fn full_box(body: &[u8]) -> Option<(u8, u32, Cursor<'_>)> {
    let mut c = Cursor::new(body);
    let v = c.u32()?;
    Some(((v >> 24) as u8, v & 0x00FF_FFFF, c))
}

impl Heif {
    /// The container of a HEIF file, or `None` if it has no `meta` box with
    /// a primary item.
    pub(super) fn parse(file: &[u8]) -> Option<Heif> {
        let mut top = Cursor::new(file);
        while let Some((kind, body)) = top.next_box() {
            if &kind == b"meta" {
                let (_, _, c) = full_box(body)?;
                let mut heif = Heif::default();
                heif.read_meta(c.rest());
                return (heif.primary != 0 || heif.items.len() == 1).then(|| {
                    if heif.primary == 0 {
                        heif.primary = *heif.items.keys().next().unwrap_or(&0);
                    }
                    heif
                });
            }
        }
        None
    }

    fn read_meta(&mut self, body: &[u8]) {
        let mut c = Cursor::new(body);
        while let Some((kind, body)) = c.next_box() {
            // One damaged box costs only what it describes.
            let _ = match &kind {
                b"pitm" => self.read_pitm(body),
                b"iloc" => self.read_iloc(body),
                b"iinf" => self.read_iinf(body),
                b"iref" => self.read_iref(body),
                b"iprp" => self.read_iprp(body),
                b"idat" => {
                    self.idat = body.to_vec();
                    Some(())
                }
                _ => Some(()),
            };
        }
    }

    fn item(&mut self, id: u32) -> &mut Item {
        self.items.entry(id).or_default()
    }

    fn read_pitm(&mut self, body: &[u8]) -> Option<()> {
        let (v, _, mut c) = full_box(body)?;
        self.primary = if v == 0 {
            u32::from(c.u16()?)
        } else {
            c.u32()?
        };
        Some(())
    }

    fn read_iloc(&mut self, body: &[u8]) -> Option<()> {
        let (v, _, mut c) = full_box(body)?;
        let sizes = c.u16()?;
        let offset_size = usize::from(sizes >> 12);
        let length_size = usize::from((sizes >> 8) & 0xF);
        let base_offset_size = usize::from((sizes >> 4) & 0xF);
        let index_size = if v >= 1 { usize::from(sizes & 0xF) } else { 0 };
        let count = if v < 2 { u32::from(c.u16()?) } else { c.u32()? };
        for _ in 0..(count as usize).min(MAX_ENTRIES) {
            let id = if v < 2 { u32::from(c.u16()?) } else { c.u32()? };
            let method = if v >= 1 { c.u16()? & 0xF } else { 0 };
            c.u16()?; // data_reference_index
            let base = c.uint(base_offset_size)?;
            let extents = usize::from(c.u16()?);
            let mut list = Vec::new();
            for _ in 0..extents {
                if index_size > 0 {
                    c.uint(index_size)?;
                }
                let offset = c.uint(offset_size)?;
                let length = c.uint(length_size)?;
                list.push((base.saturating_add(offset), length));
            }
            let item = self.item(id);
            item.extents = list;
            item.in_idat = method == 1;
        }
        Some(())
    }

    fn read_iinf(&mut self, body: &[u8]) -> Option<()> {
        let (v, _, mut c) = full_box(body)?;
        if v == 0 {
            c.u16()?;
        } else {
            c.u32()?;
        }
        while let Some((kind, body)) = c.next_box() {
            if &kind != b"infe" {
                continue;
            }
            let Some((v, _, mut e)) = full_box(body) else {
                continue;
            };
            if v < 2 {
                continue;
            }
            let id = if v == 2 {
                e.u16().map(u32::from)
            } else {
                e.u32()
            };
            let (Some(id), Some(_), Some(kind)) = (id, e.u16(), e.take(4)) else {
                continue;
            };
            self.item(id).kind = kind.try_into().unwrap_or_default();
        }
        Some(())
    }

    fn read_iref(&mut self, body: &[u8]) -> Option<()> {
        let (v, _, mut c) = full_box(body)?;
        while let Some((kind, body)) = c.next_box() {
            let mut r = Cursor::new(body);
            let id = |r: &mut Cursor| {
                if v == 0 {
                    r.u16().map(u32::from)
                } else {
                    r.u32()
                }
            };
            let Some(from) = id(&mut r) else { continue };
            let count = usize::from(r.u16().unwrap_or(0));
            let to: Vec<u32> = (0..count).map_while(|_| id(&mut r)).collect();
            if self.references.len() < MAX_ENTRIES {
                self.references.push((kind, from, to));
            }
        }
        Some(())
    }

    fn read_iprp(&mut self, body: &[u8]) -> Option<()> {
        let mut c = Cursor::new(body);
        while let Some((kind, body)) = c.next_box() {
            match &kind {
                b"ipco" => {
                    let mut p = Cursor::new(body);
                    while let Some((kind, body)) = p.next_box() {
                        if self.properties.len() >= MAX_ENTRIES {
                            break;
                        }
                        self.properties
                            .push(property(&kind, body).unwrap_or(Property::Other));
                    }
                }
                b"ipma" => {
                    let Some((v, flags, mut a)) = full_box(body) else {
                        continue;
                    };
                    let count = a.u32().unwrap_or(0) as usize;
                    for _ in 0..count.min(MAX_ENTRIES) {
                        let id = if v < 1 {
                            a.u16().map(u32::from)
                        } else {
                            a.u32()
                        };
                        let (Some(id), Some(n)) = (id, a.u8()) else {
                            break;
                        };
                        let mut list = Vec::new();
                        for _ in 0..n {
                            let index = if flags & 1 == 1 {
                                a.u16().map(|x| usize::from(x & 0x7FFF))
                            } else {
                                a.u8().map(|x| usize::from(x & 0x7F))
                            };
                            match index {
                                Some(0) => {}
                                Some(i) => list.push(i - 1),
                                None => break,
                            }
                        }
                        self.item(id).properties.extend(list);
                    }
                }
                _ => {}
            }
        }
        Some(())
    }

    /// The bytes of item `id`: its extents, in order (an extent past the
    /// file's end is cut there). `None` when it has none at all.
    pub(super) fn data(&self, file: &[u8], id: u32) -> Option<Vec<u8>> {
        let item = self.items.get(&id)?;
        let source = if item.in_idat { &self.idat[..] } else { file };
        // Extents may all name the same region: what is gathered is bounded
        // (thousands of references to 1 MiB are not tens of GiB).
        const MAX_ITEM_BYTES: usize = 256 << 20;
        let mut out = Vec::new();
        for &(offset, length) in &item.extents {
            let start = usize::try_from(offset).ok()?.min(source.len());
            // A length of 0 means "to the end".
            let end = if length == 0 {
                source.len()
            } else {
                start
                    .saturating_add(usize::try_from(length).ok()?)
                    .min(source.len())
            };
            if out.len() + (end - start) > MAX_ITEM_BYTES {
                return None;
            }
            out.extend_from_slice(&source[start..end]);
        }
        (!out.is_empty()).then_some(out)
    }

    pub(super) fn props(&self, id: u32) -> impl Iterator<Item = &Property> {
        self.items
            .get(&id)
            .into_iter()
            .flat_map(|i| i.properties.iter())
            .filter_map(|&p| self.properties.get(p))
    }

    /// Items `id` refers to with reference type `kind` (a grid's tiles).
    pub(super) fn references_from(&self, kind: &[u8; 4], id: u32) -> Vec<u32> {
        self.references
            .iter()
            .filter(|(k, from, _)| k == kind && *from == id)
            .flat_map(|(_, _, to)| to.iter().copied())
            .collect()
    }

    /// Items referring to `id` with reference type `kind` (its alpha plane,
    /// `auxl`; its thumbnails, `thmb`).
    pub(super) fn references_to(&self, kind: &[u8; 4], id: u32) -> Vec<u32> {
        self.references
            .iter()
            .filter(|(k, _, to)| k == kind && to.contains(&id))
            .map(|(_, from, _)| *from)
            .collect()
    }
}

/// A configuration box as a property (also a video's sample entry's).
pub(super) fn parse_property(kind: &[u8; 4], body: &[u8]) -> Option<Property> {
    property(kind, body)
}

fn property(kind: &[u8; 4], body: &[u8]) -> Option<Property> {
    Some(match kind {
        b"av1C" => Property::Av1Config(body.get(4..)?.to_vec()),
        b"hvcC" => {
            // 22 bytes of profile/format fields, then arrays of NAL units.
            let length_size = usize::from(*body.get(21)? & 3) + 1;
            let mut c = Cursor::new(body.get(22..)?);
            let arrays = c.u8()?;
            let mut nals = Vec::new();
            for _ in 0..arrays {
                c.u8()?;
                for _ in 0..c.u16()? {
                    let len = usize::from(c.u16()?);
                    nals.push(c.take(len)?.to_vec());
                }
            }
            Property::HevcConfig { nals, length_size }
        }
        b"colr" if body.get(..4) == Some(b"nclx") => {
            let mut c = Cursor::new(&body[4..]);
            let (_primaries, _transfer, matrix) = (c.u16()?, c.u16()?, c.u16()?);
            Property::Color {
                matrix,
                full_range: c.u8()? & 0x80 != 0,
            }
        }
        b"irot" => Property::Rotation(*body.first()? & 3),
        b"imir" => Property::Mirror(*body.first()? & 1),
        b"auxC" => {
            let (_, _, c) = full_box(body)?;
            let rest = c.rest();
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            Property::Auxiliary(String::from_utf8_lossy(&rest[..end]).into_owned())
        }
        _ => Property::Other,
    })
}

/// A `grid` item's layout: `(rows, columns, output width, output height)`.
pub(super) fn grid_layout(data: &[u8]) -> Option<(usize, usize, u32, u32)> {
    let mut c = Cursor::new(data);
    let _version = c.u8()?;
    let flags = c.u8()?;
    let rows = usize::from(c.u8()?) + 1;
    let columns = usize::from(c.u8()?) + 1;
    let (width, height) = if flags & 1 == 1 {
        (c.u32()?, c.u32()?)
    } else {
        (u32::from(c.u16()?), u32::from(c.u16()?))
    };
    Some((rows, columns, width, height))
}

// --- The picture ------------------------------------------------------------

use ::image::{DynamicImage, GenericImage};

use super::yuv::Yuv;
use crate::error::ForensicsError;

fn err(msg: &str) -> ForensicsError {
    ForensicsError::Viewer(msg.to_string())
}

/// Pixels a grid may claim (its tiles are allocated as one picture).
const MAX_GRID_PIXELS: u64 = 256_000_000;
/// Derived items followed at most (a grid of grids...).
const MAX_ITEM_DEPTH: usize = 4;

/// What one coded item decodes to; `kind` is its item type.
type Decoder<'a> = dyn Fn(&[u8; 4], &[u8], &[Property]) -> Result<Yuv, ForensicsError> + Sync + 'a;

/// The primary picture of a HEIF file, with its alpha plane and its
/// rotation/mirroring applied. `partial`: some tiles couldn't be decoded
/// (left black). `decode` turns one coded item (`av01`, `hvc1`) into
/// planes -- an error for a codec there's no decoder for.
pub(super) fn picture(
    file: &[u8],
    decode: &Decoder,
    partial: &mut bool,
) -> Result<DynamicImage, ForensicsError> {
    let heif = Heif::parse(file).ok_or_else(|| err("conteneur HEIF illisible"))?;
    let primary = heif.primary;
    let color = |yuv: &Yuv, colr: Option<(u16, bool)>| DynamicImage::ImageRgb8(yuv.to_rgb(colr));
    let mut img = render(&heif, file, primary, decode, &color, partial, 0)?;
    // An alpha plane: an auxiliary item (`auxl`) of an alpha type.
    let alpha_item = heif
        .references_to(b"auxl", primary)
        .into_iter()
        .find(|&id| {
            heif.props(id)
                .any(|p| matches!(p, Property::Auxiliary(t) if t.contains("alpha")))
        });
    if let Some(alpha_id) = alpha_item {
        let mask = |yuv: &Yuv, _: Option<(u16, bool)>| DynamicImage::ImageLuma8(yuv.to_alpha());
        let mut ignored = false;
        if let Ok(alpha) = render(&heif, file, alpha_id, decode, &mask, &mut ignored, 0) {
            let alpha = alpha.to_luma8();
            if alpha.dimensions() == (img.width(), img.height()) {
                let mut rgba = img.to_rgba8();
                for (p, a) in rgba.pixels_mut().zip(alpha.pixels()) {
                    p.0[3] = a.0[0];
                }
                img = DynamicImage::ImageRgba8(rgba);
            }
        }
    }
    Ok(transformed(&heif, primary, img))
}

/// `img` with the rotations and mirrorings item `id` lists, in order.
fn transformed(heif: &Heif, id: u32, mut img: DynamicImage) -> DynamicImage {
    for p in heif.props(id) {
        img = match p {
            Property::Rotation(1) => img.rotate270(),
            Property::Rotation(2) => img.rotate180(),
            Property::Rotation(3) => img.rotate90(),
            Property::Mirror(0) => img.fliph(),
            Property::Mirror(1) => img.flipv(),
            _ => img,
        };
    }
    img
}

/// Thumbnails kept at most.
const MAX_THUMBNAILS: usize = 8;

/// What a HEIF file carries beside its primary picture.
pub(super) struct Extras {
    /// The primary picture's thumbnails (`thmb`), as pictures, with the item
    /// each came from.
    pub thumbnails: Vec<(u32, DynamicImage)>,
    /// The Exif item's TIFF block (after its offset prefix).
    pub exif: Option<Vec<u8>>,
}

pub(super) fn extras(file: &[u8], decode: &Decoder) -> Option<Extras> {
    let heif = Heif::parse(file)?;
    let color = |yuv: &Yuv, colr: Option<(u16, bool)>| DynamicImage::ImageRgb8(yuv.to_rgb(colr));
    let mut thumbnails = Vec::new();
    for id in heif.references_to(b"thmb", heif.primary) {
        if thumbnails.len() >= MAX_THUMBNAILS {
            break;
        }
        let mut broken = false;
        let Ok(img) = render(&heif, file, id, decode, &color, &mut broken, 0) else {
            continue;
        };
        // Oriented like the picture it stands for: by its own properties
        // when it has any, else by the primary's.
        let own = heif
            .props(id)
            .any(|p| matches!(p, Property::Rotation(_) | Property::Mirror(_)));
        let img = transformed(&heif, if own { id } else { heif.primary }, img);
        thumbnails.push((id, img));
    }
    let exif = heif
        .items
        .iter()
        .filter(|(_, i)| &i.kind == b"Exif")
        .map(|(id, _)| *id)
        .min()
        .and_then(|id| heif.data(file, id))
        .and_then(|d| {
            let skip =
                4usize.checked_add(u32::from_be_bytes(d.get(..4)?.try_into().ok()?) as usize)?;
            d.get(skip..).map(<[u8]>::to_vec)
        })
        .filter(|t| !t.is_empty());
    Some(Extras { thumbnails, exif })
}

type Convert<'a> = dyn Fn(&Yuv, Option<(u16, bool)>) -> DynamicImage + Sync + 'a;

/// Item `id` as a picture: coded, or a grid of tiles, or an identity
/// derivation of another item.
fn render(
    heif: &Heif,
    file: &[u8],
    id: u32,
    decode: &Decoder,
    convert: &Convert,
    partial: &mut bool,
    depth: usize,
) -> Result<DynamicImage, ForensicsError> {
    if depth > MAX_ITEM_DEPTH {
        return Err(err("éléments HEIF imbriqués trop profondément"));
    }
    let item = heif
        .items
        .get(&id)
        .ok_or_else(|| err("élément HEIF absent"))?;
    let colr = heif.props(id).find_map(|p| match p {
        Property::Color { matrix, full_range } => Some((*matrix, *full_range)),
        _ => None,
    });
    match &item.kind {
        b"grid" => {
            let layout = heif
                .data(file, id)
                .and_then(|d| grid_layout(&d))
                .ok_or_else(|| err("grille HEIF illisible"))?;
            let (rows, columns, width, height) = layout;
            if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MAX_GRID_PIXELS {
                return Err(err("grille HEIF de taille invalide"));
            }
            let tiles = heif.references_from(b"dimg", id);
            let tiles = &tiles[..tiles.len().min(rows * columns)];
            // Tiles are independent pictures: decoded in parallel.
            let threads = std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(tiles.len().max(1));
            let next = std::sync::atomic::AtomicUsize::new(0);
            // Decoded tiles are all held until composed: their pixels, all of
            // them, within a budget (one tile referenced a thousand times is
            // a thousand pictures). Past it, the grid is refused.
            let held = std::sync::atomic::AtomicU64::new(0);
            let over = std::sync::atomic::AtomicBool::new(false);
            let decoded: Vec<(usize, Result<DynamicImage, ForensicsError>, bool)> =
                std::thread::scope(|s| {
                    let workers: Vec<_> = (0..threads)
                        .map(|_| {
                            s.spawn(|| {
                                let mut out = Vec::new();
                                loop {
                                    if over.load(std::sync::atomic::Ordering::Relaxed) {
                                        break;
                                    }
                                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    let Some(&tile) = tiles.get(i) else { break };
                                    let mut broken = false;
                                    // A tile's panic stays the tile's.
                                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                        || {
                                            render(
                                                heif,
                                                file,
                                                tile,
                                                decode,
                                                convert,
                                                &mut broken,
                                                depth + 1,
                                            )
                                        },
                                    ))
                                    .unwrap_or_else(|_| Err(err("tuile HEIF illisible")));
                                    if let Ok(t) = &r {
                                        let px = u64::from(t.width()) * u64::from(t.height());
                                        let total = held
                                            .fetch_add(px, std::sync::atomic::Ordering::Relaxed)
                                            + px;
                                        if total > 2 * MAX_GRID_PIXELS {
                                            over.store(true, std::sync::atomic::Ordering::Relaxed);
                                            break;
                                        }
                                    }
                                    out.push((i, r, broken));
                                }
                                out
                            })
                        })
                        .collect();
                    workers
                        .into_iter()
                        .flat_map(|w| w.join().unwrap_or_default())
                        .collect()
                });
            if over.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(err("tuiles HEIF trop nombreuses ou trop grandes"));
            }
            let mut decoded = decoded;
            decoded.sort_by_key(|(i, _, _)| *i);
            let mut canvas: Option<DynamicImage> = None;
            let mut tile_size = None;
            let mut first_error = None;
            for (i, result, broken) in decoded {
                *partial |= broken;
                let t = match result {
                    Ok(t) => t,
                    Err(e) => {
                        *partial = true;
                        first_error.get_or_insert(e);
                        continue;
                    }
                };
                let (tw, th) = *tile_size.get_or_insert((t.width(), t.height()));
                let canvas = canvas.get_or_insert_with(|| match t {
                    DynamicImage::ImageLuma8(_) => DynamicImage::new_luma8(width, height),
                    _ => DynamicImage::new_rgb8(width, height),
                });
                let (x, y) = ((i % columns) as u32 * tw, (i / columns) as u32 * th);
                // Tiles past the output size are cropped (the grid's own rule).
                let visible = t.crop_imm(
                    0,
                    0,
                    tw.min(width.saturating_sub(x)),
                    th.min(height.saturating_sub(y)),
                );
                let _ = canvas.copy_from(&visible, x, y);
            }
            if tiles.len() < rows * columns {
                *partial = true;
            }
            // No tile at all: why the first one failed (a codec with no
            // decoder says so).
            canvas.ok_or_else(|| first_error.unwrap_or_else(|| err("aucune tuile HEIF décodable")))
        }
        b"iden" => {
            let source = *heif
                .references_from(b"dimg", id)
                .first()
                .ok_or_else(|| err("élément HEIF dérivé sans source"))?;
            render(heif, file, source, decode, convert, partial, depth + 1)
        }
        kind => {
            let data = heif
                .data(file, id)
                .ok_or_else(|| err("données HEIF absentes"))?;
            let props: Vec<Property> = heif.props(id).cloned().collect();
            let yuv = decode(kind, &data, &props)?;
            Ok(convert(&yuv, colr))
        }
    }
}
