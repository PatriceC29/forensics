//! Fallback fonts, for text whose font the file doesn't embed -- the
//! application's own (`assets/fonts`, see its README for sources and
//! licenses), never the platform's. A font named like the standard ones
//! (Helvetica/Arial, Times, Courier, bold, italic) gets the metric-
//! compatible Liberation face; characters it lacks fall back to DejaVu
//! Sans, then to the Noto font of their script (Hangul included), CJK to
//! Droid Sans Fallback. Characters are drawn one by one, unshaped (a PDF's text
//! is already a sequence of glyphs; complex scripts lose their joining).

use std::sync::OnceLock;

use resvg::tiny_skia::{Path, PathBuilder, Transform};

macro_rules! fonts {
    ($($name:literal),* $(,)?) => {
        [$(($name, include_bytes!(concat!("../../../assets/fonts/", $name, ".ttf.z")) as &[u8])),*]
    };
}

/// Every font: its name and zlib-compressed data.
static FONTS: [(&str, &[u8]); 34] = fonts![
    "LiberationSans-Regular",
    "LiberationSans-Bold",
    "LiberationSans-Italic",
    "LiberationSans-BoldItalic",
    "LiberationSerif-Regular",
    "LiberationSerif-Bold",
    "LiberationSerif-Italic",
    "LiberationSerif-BoldItalic",
    "LiberationMono-Regular",
    "LiberationMono-Bold",
    "LiberationMono-Italic",
    "LiberationMono-BoldItalic",
    "DejaVuSans",
    "DroidSansFallbackFull",
    "NotoSans-arabic",
    "NotoSans-hebrew",
    "NotoSans-armenian",
    "NotoSans-georgian",
    "NotoSans-ethiopic",
    "NotoSans-devanagari",
    "NotoSans-bengali",
    "NotoSans-gurmukhi",
    "NotoSans-gujarati",
    "NotoSans-oriya",
    "NotoSans-tamil",
    "NotoSans-telugu",
    "NotoSans-kannada",
    "NotoSans-malayalam",
    "NotoSans-sinhala",
    "NotoSans-thai",
    "NotoSans-lao",
    "NotoSans-khmer",
    "NotoSans-myanmar",
    "NotoSans-korean",
];

const DEJAVU: usize = 12;
const DROID: usize = 13;

/// A font's data, inflated on first use.
fn data(i: usize) -> Option<&'static [u8]> {
    static CACHE: [OnceLock<Vec<u8>>; 34] = [const { OnceLock::new() }; 34];
    let (_, z) = FONTS.get(i)?;
    let d = CACHE[i].get_or_init(|| {
        use std::io::Read;
        let mut out = Vec::new();
        let _ = flate2::read::ZlibDecoder::new(*z).read_to_end(&mut out);
        out
    });
    (!d.is_empty()).then_some(d.as_slice())
}

/// The face standing in for a font: Liberation Sans, Serif or Mono, its
/// weight and slant; or the Symbol / ZapfDingbats character sets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Substitute {
    face: usize,
    pub symbols: Symbols,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Symbols {
    None,
    Symbol,
    Dingbats,
    Wingdings,
}

impl Substitute {
    /// The stand-in for font `name` (a subset prefix `ABCDEF+` ignored),
    /// with the hints of a PDF font descriptor: flags (fixed pitch 1,
    /// serif 2, italic 64, force bold 1 << 18) and weight.
    pub fn pick(name: &str, flags: i64, weight: Option<f64>) -> Substitute {
        let base = name
            .split_once('+')
            .map_or(name, |(p, rest)| if p.len() == 6 { rest } else { name });
        let n = base.to_ascii_lowercase();
        let has = |w: &[&str]| w.iter().any(|w| n.contains(w));
        let symbols = if has(&["wingding"]) {
            Symbols::Wingdings
        } else if has(&["dingbat", "zapf"]) {
            Symbols::Dingbats
        } else if n == "symbol" || n.starts_with("symbol,") || n.starts_with("symbolmt") {
            Symbols::Symbol
        } else {
            Symbols::None
        };
        let mono = flags & 1 != 0 || has(&["courier", "mono", "consolas", "typewriter", "fixed"]);
        let serif = !mono
            && !has(&[
                "sans",
                "arial",
                "helvetica",
                "verdana",
                "tahoma",
                "calibri",
                "gothic",
            ])
            && (flags & 2 != 0
                || has(&[
                    "times", "serif", "roman", "georgia", "garamond", "cambria", "minion",
                    "palatino", "book", "century", "bodoni",
                ]));
        let bold = flags & (1 << 18) != 0
            || weight.is_some_and(|w| w >= 600.0)
            || has(&["bold", "black", "heavy", "demi", "semibold", "extrabold"]);
        let italic = flags & 64 != 0 || has(&["italic", "oblique", "slanted"]);
        let family = if mono {
            8
        } else if serif {
            4
        } else {
            0
        };
        Substitute {
            face: family + usize::from(bold) + 2 * usize::from(italic),
            symbols,
        }
    }

    /// The Unicode value of code `code` in the Symbol or ZapfDingbats
    /// built-in encoding.
    pub fn builtin_unicode(&self, code: u32) -> Option<u32> {
        match self.symbols {
            Symbols::Symbol => symbol(code),
            Symbols::Dingbats => dingbat(code),
            Symbols::Wingdings => wingding(code),
            Symbols::None => None,
        }
    }

    /// Character `ch`'s outline (1000 units per em, y up) and advance.
    pub fn glyph(&self, ch: u32) -> Option<(Option<Path>, f32)> {
        let c = char::from_u32(ch)?;
        let candidates = [self.face, DEJAVU, script_font(ch).unwrap_or(DEJAVU), DROID];
        for &i in &candidates {
            let Some(d) = data(i) else { continue };
            let Ok(face) = ttf_parser::Face::parse(d, 0) else {
                continue;
            };
            let Some(gid) = face.glyph_index(c) else {
                continue;
            };
            let scale = 1000.0 / f32::from(face.units_per_em().max(16));
            let mut b = Builder(PathBuilder::new());
            let path = face
                .outline_glyph(gid, &mut b)
                .and_then(|_| b.0.finish())
                .and_then(|p| p.transform(Transform::from_scale(scale, scale)));
            let advance = f32::from(face.glyph_hor_advance(gid).unwrap_or(0)) * scale;
            return Some((path, advance));
        }
        None
    }
}

/// The Noto font of a code point's script, or Droid for CJK and Hangul.
fn script_font(ch: u32) -> Option<usize> {
    let font = |name: &str| FONTS.iter().position(|(n, _)| *n == name);
    Some(match ch {
        0x0530..=0x058F => font("NotoSans-armenian")?,
        0x0590..=0x05FF | 0xFB1D..=0xFB4F => font("NotoSans-hebrew")?,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF => {
            font("NotoSans-arabic")?
        }
        0x0900..=0x097F | 0xA8E0..=0xA8FF => font("NotoSans-devanagari")?,
        0x0980..=0x09FF => font("NotoSans-bengali")?,
        0x0A00..=0x0A7F => font("NotoSans-gurmukhi")?,
        0x0A80..=0x0AFF => font("NotoSans-gujarati")?,
        0x0B00..=0x0B7F => font("NotoSans-oriya")?,
        0x0B80..=0x0BFF => font("NotoSans-tamil")?,
        0x0C00..=0x0C7F => font("NotoSans-telugu")?,
        0x0C80..=0x0CFF => font("NotoSans-kannada")?,
        0x0D00..=0x0D7F => font("NotoSans-malayalam")?,
        0x0D80..=0x0DFF => font("NotoSans-sinhala")?,
        0x0E00..=0x0E7F => font("NotoSans-thai")?,
        0x0E80..=0x0EFF => font("NotoSans-lao")?,
        0x1000..=0x109F | 0xAA60..=0xAA7F => font("NotoSans-myanmar")?,
        0x10A0..=0x10FF | 0x2D00..=0x2D2F => font("NotoSans-georgian")?,
        0x1200..=0x139F | 0x2D80..=0x2DDF => font("NotoSans-ethiopic")?,
        0x1780..=0x17FF | 0x19E0..=0x19FF => font("NotoSans-khmer")?,
        0x1100..=0x11FF | 0x3130..=0x318F | 0xA960..=0xA97F | 0xAC00..=0xD7FF => {
            font("NotoSans-korean")?
        }
        0x2E80..=0x9FFF
        | 0xF900..=0xFAFF
        | 0xFE30..=0xFE4F
        | 0xFF00..=0xFFEF
        | 0x20000..=0x2FFFF => DROID,
        _ => return None,
    })
}

struct Builder(PathBuilder);

impl ttf_parser::OutlineBuilder for Builder {
    fn move_to(&mut self, x: f32, y: f32) {
        self.0.move_to(x, y);
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.0.line_to(x, y);
    }
    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        self.0.quad_to(x1, y1, x, y);
    }
    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.0.cubic_to(x1, y1, x2, y2, x, y);
    }
    fn close(&mut self) {
        self.0.close();
    }
}

/// Adobe's Symbol encoding: the codes that aren't plain ASCII.
fn symbol(code: u32) -> Option<u32> {
    const UPPER: &str = "ΑΒΧΔΕΦΓΗΙϑΚΛΜΝΟΠΘΡΣΤΥςΩΞΨΖ";
    const LOWER: &str = "αβχδεφγηιϕκλμνοπθρστυϖωξψζ";
    let u = match code {
        0x41..=0x5A => UPPER.chars().nth((code - 0x41) as usize)? as u32,
        0x61..=0x7A => LOWER.chars().nth((code - 0x61) as usize)? as u32,
        0x22 => 0x2200,
        0x24 => 0x2203,
        0x27 => 0x220B,
        0x2A => 0x2217,
        0x2D => 0x2212,
        0x40 => 0x2245,
        0x5C => 0x2234,
        0x5E => 0x22A5,
        0x60 => 0xF8E5,
        0x7E => 0x223C,
        0xA0 => 0x20AC,
        0xA1 => 0x03D2,
        0xA2 => 0x2032,
        0xA3 => 0x2264,
        0xA4 => 0x2044,
        0xA5 => 0x221E,
        0xA6 => 0x0192,
        0xA7 => 0x2663,
        0xA8 => 0x2666,
        0xA9 => 0x2665,
        0xAA => 0x2660,
        0xAB => 0x2194,
        0xAC => 0x2190,
        0xAD => 0x2191,
        0xAE => 0x2192,
        0xAF => 0x2193,
        0xB0 => 0x00B0,
        0xB1 => 0x00B1,
        0xB2 => 0x2033,
        0xB3 => 0x2265,
        0xB4 => 0x00D7,
        0xB5 => 0x221D,
        0xB6 => 0x2202,
        0xB7 => 0x2022,
        0xB8 => 0x00F7,
        0xB9 => 0x2260,
        0xBA => 0x2261,
        0xBB => 0x2248,
        0xBC => 0x2026,
        0xC0 => 0x2135,
        0xC1 => 0x2111,
        0xC2 => 0x211C,
        0xC3 => 0x2118,
        0xC4 => 0x2297,
        0xC5 => 0x2295,
        0xC6 => 0x2205,
        0xC7 => 0x2229,
        0xC8 => 0x222A,
        0xC9 => 0x2283,
        0xCA => 0x2287,
        0xCB => 0x2284,
        0xCC => 0x2282,
        0xCD => 0x2286,
        0xCE => 0x2208,
        0xCF => 0x2209,
        0xD0 => 0x2220,
        0xD1 => 0x2207,
        0xD2 | 0xE2 => 0x00AE,
        0xD3 | 0xE3 => 0x00A9,
        0xD4 | 0xE4 => 0x2122,
        0xD5 => 0x220F,
        0xD6 => 0x221A,
        0xD7 => 0x22C5,
        0xD8 => 0x00AC,
        0xD9 => 0x2227,
        0xDA => 0x2228,
        0xDB => 0x21D4,
        0xDC => 0x21D0,
        0xDD => 0x21D1,
        0xDE => 0x21D2,
        0xDF => 0x21D3,
        0xE0 => 0x25CA,
        0xE1 => 0x2329,
        0xE5 => 0x2211,
        0xF1 => 0x232A,
        0xF2 => 0x222B,
        0x20..=0x7E => code,
        _ => return None,
    };
    Some(u)
}

/// ZapfDingbats: codes 0x21-0x7E and 0xA1-0xFE follow Unicode's Dingbats
/// block in order, except where Unicode already had the character.
fn dingbat(code: u32) -> Option<u32> {
    Some(match code {
        0x20 => 0x20,
        0x25 => 0x260E,
        0x2A => 0x261B,
        0x2B => 0x261E,
        0x48 => 0x2605,
        0x6C => 0x25CF,
        0x6E => 0x25A0,
        0x73 => 0x25B2,
        0x74 => 0x25BC,
        0x75 => 0x25C6,
        0x77 => 0x25D7,
        0x21..=0x7E => 0x2700 + code - 0x20,
        0xA8 => 0x2663,
        0xA9 => 0x2666,
        0xAA => 0x2665,
        0xAB => 0x2660,
        0xAC..=0xB5 => 0x2460 + code - 0xAC,
        0xD5 => 0x2192,
        0xD6 => 0x2194,
        0xD7 => 0x2195,
        0xA1..=0xFE => 0x2760 + code - 0xA0,
        _ => return None,
    })
}

/// Wingdings (a Windows symbol font often left out of PDFs): the
/// characters forms and lists use -- boxes, check marks, bullets, arrows,
/// circled numbers.
fn wingding(code: u32) -> Option<u32> {
    Some(match code {
        0x20 => 0x20,
        0x21 => 0x270F,
        0x22 => 0x2702,
        0x23 => 0x2701,
        0x28 => 0x260E,
        0x2A => 0x2709,
        0x4A => 0x263A,
        0x4C => 0x2639,
        0x4E => 0x2620,
        0x51 => 0x2708,
        0x52 => 0x263C,
        0x54 => 0x2744,
        0x56 => 0x271E,
        0x58 => 0x2720,
        0x59 => 0x2721,
        0x5A => 0x262A,
        0x5B => 0x262F,
        0x5D => 0x2638,
        0x5E..=0x69 => 0x2648 + code - 0x5E,
        0x6C => 0x25CF,
        0x6D => 0x274D,
        0x6E => 0x25A0,
        0x6F | 0x70 => 0x25A1,
        0x71 => 0x2751,
        0x72 => 0x2752,
        0x73 | 0x77 => 0x25C6,
        0x74 | 0x75 => 0x25C6,
        0x76 => 0x2756,
        0x78 => 0x2327,
        0x7A => 0x2318,
        0x7B => 0x2740,
        0x7C => 0x273F,
        0x7D => 0x275D,
        0x7E => 0x275E,
        0x80 => 0x24EA,
        0x81..=0x8A => 0x2460 + code - 0x81,
        0x8B => 0x24FF,
        0x8C..=0x95 => 0x2776 + code - 0x8C,
        0x9F => 0x2022,
        0xA1 => 0x25CB,
        0xA2 => 0x2B55,
        0xA4 => 0x25C9,
        0xA5 => 0x25CE,
        0xA7 => 0x25AA,
        0xA8 => 0x25FB,
        0xAA => 0x2726,
        0xAB => 0x2605,
        0xAC => 0x2736,
        0xAD => 0x2734,
        0xAE => 0x2739,
        0xAF => 0x2735,
        0xD8 => 0x27A2,
        0xDF => 0x2190,
        0xE0 => 0x2192,
        0xE1 => 0x2191,
        0xE2 => 0x2193,
        0xE8 => 0x2794,
        0xEF => 0x21E6,
        0xF0 => 0x21E8,
        0xF1 => 0x21E7,
        0xF2 => 0x21E9,
        0xFB => 0x2717,
        0xFC => 0x2714,
        0xFD => 0x2612,
        0xFE => 0x2611,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitutes_and_scripts() {
        assert_eq!(Substitute::pick("ABCDEF+Helvetica-Bold", 0, None).face, 1);
        assert_eq!(Substitute::pick("Times-Italic", 0, None).face, 6);
        assert_eq!(Substitute::pick("CourierNewPSMT", 0, None).face, 8);
        assert_eq!(
            Substitute::pick("ZapfDingbats", 0, None).symbols,
            Symbols::Dingbats
        );
        let s = Substitute::pick("Helvetica", 0, None);
        // Latin from Liberation (Helvetica's 'a' is 556 units wide).
        assert_eq!(s.glyph('a' as u32).unwrap().1.round(), 556.0);
        // Other scripts from the fallbacks.
        for ch in ['ж', 'ש', 'ب', 'क', 'ก', '中', '한', 'ა', '✔'] {
            assert!(s.glyph(ch as u32).and_then(|g| g.0).is_some(), "{ch}");
        }
        assert_eq!(s.builtin_unicode(0x34), None);
        assert_eq!(
            Substitute::pick("ZapfDingbats", 0, None).builtin_unicode(0x34),
            Some(0x2714)
        );
        assert_eq!(
            Substitute::pick("Symbol", 0, None).builtin_unicode(b'a'.into()),
            Some(0x3B1)
        );
    }
}
