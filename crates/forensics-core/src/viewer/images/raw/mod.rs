//! Camera RAW files, decoded and developed here (no platform codec): each
//! format's own decoder turns the file into sensor data (`Sensor`), one
//! development pipeline turns that into a picture -- black level, white
//! balance as shot, demosaicing (Bayer or X-Trans), the camera's color
//! matrix when the file has one (DNG), automatic exposure, sRGB gamma,
//! orientation. Written from the formats' public descriptions (DNG
//! specification, TIFF/EP, ITU-T T.81) and their documented reverse
//! engineering; verified sample-exact against LibRaw's unpacking
//! (`tests::raw_matches_libraw`).

mod arw;
mod bits;
mod cr2;
mod cr3;
mod develop;
mod dng;
mod ljpeg;
mod nef;
mod orf;
mod pef;
mod raf;
mod raf_compressed;
mod rw2;
mod tiff;

use crate::error::ForensicsError;

pub(crate) use develop::develop;

type Result<T> = std::result::Result<T, ForensicsError>;

fn bad(what: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("RAW : {what}"))
}

fn unsupported(what: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("RAW : non pris en charge ({what})"))
}

/// Sensor samples a file may have (the largest cameras are ~100 MP; the
/// 80 MP high-resolution modes exist).
const MAX_SAMPLES: usize = 200_000_000;

/// The color of each sensor site.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Cfa {
    /// A 2x2 Bayer pattern: colors (0 R, 1 G, 2 B) at (0,0), (1,0), (0,1),
    /// (1,1).
    Bayer([u8; 4]),
    /// Fujifilm's 6x6 X-Trans pattern, row-major.
    XTrans([u8; 36]),
    /// Already three samples per pixel (a linear DNG).
    Rgb,
}

impl Cfa {
    pub(crate) fn color(&self, x: usize, y: usize) -> u8 {
        match self {
            Cfa::Bayer(p) => p[(y & 1) * 2 + (x & 1)],
            Cfa::XTrans(p) => p[(y % 6) * 6 + x % 6],
            Cfa::Rgb => 1,
        }
    }
}

/// A RAW file's sensor data and what developing it needs.
#[derive(Debug, Clone)]
pub(crate) struct Sensor {
    /// The whole sensor area as stored (masked margins included),
    /// row-major; `Cfa::Rgb`: three samples per site.
    pub width: usize,
    pub height: usize,
    pub data: Vec<u16>,
    /// The visible area: left, top, width, height.
    pub crop: [usize; 4],
    pub cfa: Cfa,
    /// Black level per color (R, G, B).
    pub black: [f32; 3],
    pub white: f32,
    /// White balance as shot: multipliers per color.
    pub wb: [f32; 3],
    /// Camera RGB to linear sRGB, when the file says (DNG).
    pub matrix: Option<[[f32; 3]; 3]>,
    /// EXIF orientation (1: none).
    pub orientation: u16,
    /// Parts of the data couldn't be decoded (damaged, truncated).
    pub partial: bool,
}

impl Sensor {
    fn new(width: usize, height: usize, cfa: Cfa) -> Result<Self> {
        let per_site = if cfa == Cfa::Rgb { 3 } else { 1 };
        let samples = width
            .checked_mul(height)
            .and_then(|n| n.checked_mul(per_site))
            .filter(|&n| width >= 2 && height >= 2 && n <= MAX_SAMPLES)
            .ok_or_else(|| bad("taille du capteur invalide"))?;
        Ok(Sensor {
            width,
            height,
            data: vec![0; samples],
            crop: [0, 0, width, height],
            cfa,
            black: [0.0; 3],
            white: 65535.0,
            wb: [1.0; 3],
            matrix: None,
            orientation: 1,
            partial: false,
        })
    }
}

/// Fills `s` with 16-bit samples from `data` in `order`; a short `data`
/// (a truncated file) fills what it has and marks the sensor partial.
fn fill_u16(data: &[u8], order: tiff::Order, s: &mut Sensor) {
    let n = (data.len() / 2).min(s.data.len());
    for (i, v) in s.data.iter_mut().take(n).enumerate() {
        let b = [data[i * 2], data[i * 2 + 1]];
        *v = match order {
            tiff::Order::Little => u16::from_le_bytes(b),
            tiff::Order::Big => u16::from_be_bytes(b),
        };
    }
    if n < s.data.len() {
        s.partial = true;
    }
}

/// Decodes the sensor data of RAW file `bytes` (named `name`).
pub(crate) fn decode(bytes: &[u8], name: &str) -> Result<Sensor> {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if bytes.get(4..12) == Some(b"ftypcrx ") {
        return cr3::decode(bytes);
    }
    if bytes.starts_with(b"FUJIFILMCCD-RAW") {
        return raf::decode(bytes);
    }
    if bytes.starts_with(b"IIU\0") {
        return rw2::decode(&tiff::Tiff::parse(bytes, 0)?);
    }
    if bytes.starts_with(b"IIRO") || bytes.starts_with(b"IIRS") || bytes.starts_with(b"MMOR") {
        return orf::decode(&tiff::Tiff::parse(bytes, 0)?);
    }
    let tiff_magic = bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*");
    if tiff_magic {
        let t = tiff::Tiff::parse(bytes, 0)?;
        if t.find(50706).is_some() {
            return dng::decode(&t);
        }
        if ext == "cr2" || bytes.get(8..10) == Some(b"CR") {
            return cr2::decode(&t);
        }
        let make = t
            .find(271)
            .map(|(_, e)| t.string(e))
            .unwrap_or_default()
            .to_ascii_uppercase();
        if make.starts_with("NIKON") {
            return nef::decode(&t);
        }
        if make.starts_with("SONY") {
            return arw::decode(&t);
        }
        if make.starts_with("PENTAX") || make.starts_with("RICOH") {
            return pef::decode(&t);
        }
    }
    Err(unsupported(&format!("format RAW « {ext} »")))
}

#[cfg(test)]
mod tests;
