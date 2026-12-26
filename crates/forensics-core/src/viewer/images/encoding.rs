//! Simple fonts' built-in encodings (ISO 32000-1 Annex D): Standard,
//! WinAnsi and MacRoman, code to glyph name; and the Unicode value of the
//! glyph names they use (what a TrueType font's Unicode `cmap` needs).

use std::collections::HashMap;
use std::sync::OnceLock;

/// Codes 32 to 255, one name per code ("." for none).
const STANDARD: &str = "space exclam quotedbl numbersign dollar percent ampersand quoteright parenleft parenright asterisk plus comma hyphen period slash zero one two three four five six seven eight nine colon semicolon less equal greater question at A B C D E F G H I J K L M N O P Q R S T U V W X Y Z bracketleft backslash bracketright asciicircum underscore quoteleft a b c d e f g h i j k l m n o p q r s t u v w x y z braceleft bar braceright asciitilde . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . exclamdown cent sterling fraction yen florin section currency quotesingle quotedblleft guillemotleft guilsinglleft guilsinglright fi fl . endash dagger daggerdbl periodcentered . paragraph bullet quotesinglbase quotedblbase quotedblright guillemotright ellipsis perthousand . questiondown . grave acute circumflex tilde macron breve dotaccent dieresis . ring cedilla . hungarumlaut ogonek caron emdash . . . . . . . . . . . . . . . . AE . ordfeminine . . . . Lslash Oslash OE ordmasculine . . . . . ae . . . dotlessi . . lslash oslash oe germandbls . . . .";

const WIN_ANSI: &str = "space exclam quotedbl numbersign dollar percent ampersand quotesingle parenleft parenright asterisk plus comma hyphen period slash zero one two three four five six seven eight nine colon semicolon less equal greater question at A B C D E F G H I J K L M N O P Q R S T U V W X Y Z bracketleft backslash bracketright asciicircum underscore grave a b c d e f g h i j k l m n o p q r s t u v w x y z braceleft bar braceright asciitilde bullet Euro bullet quotesinglbase florin quotedblbase ellipsis dagger daggerdbl circumflex perthousand Scaron guilsinglleft OE bullet Zcaron bullet bullet quoteleft quoteright quotedblleft quotedblright bullet endash emdash tilde trademark scaron guilsinglright oe bullet zcaron Ydieresis space exclamdown cent sterling currency yen brokenbar section dieresis copyright ordfeminine guillemotleft logicalnot hyphen registered macron degree plusminus twosuperior threesuperior acute mu paragraph periodcentered cedilla onesuperior ordmasculine guillemotright onequarter onehalf threequarters questiondown Agrave Aacute Acircumflex Atilde Adieresis Aring AE Ccedilla Egrave Eacute Ecircumflex Edieresis Igrave Iacute Icircumflex Idieresis Eth Ntilde Ograve Oacute Ocircumflex Otilde Odieresis multiply Oslash Ugrave Uacute Ucircumflex Udieresis Yacute Thorn germandbls agrave aacute acircumflex atilde adieresis aring ae ccedilla egrave eacute ecircumflex edieresis igrave iacute icircumflex idieresis eth ntilde ograve oacute ocircumflex otilde odieresis divide oslash ugrave uacute ucircumflex udieresis yacute thorn ydieresis";

const MAC_ROMAN: &str = "space exclam quotedbl numbersign dollar percent ampersand quotesingle parenleft parenright asterisk plus comma hyphen period slash zero one two three four five six seven eight nine colon semicolon less equal greater question at A B C D E F G H I J K L M N O P Q R S T U V W X Y Z bracketleft backslash bracketright asciicircum underscore grave a b c d e f g h i j k l m n o p q r s t u v w x y z braceleft bar braceright asciitilde . Adieresis Aring Ccedilla Eacute Ntilde Odieresis Udieresis aacute agrave acircumflex adieresis atilde aring ccedilla eacute egrave ecircumflex edieresis iacute igrave icircumflex idieresis ntilde oacute ograve ocircumflex odieresis otilde uacute ugrave ucircumflex udieresis dagger degree cent sterling section bullet paragraph germandbls registered copyright trademark acute dieresis notequal AE Oslash infinity plusminus lessequal greaterequal yen mu partialdiff summation product pi integral ordfeminine ordmasculine Omega ae oslash questiondown exclamdown logicalnot radical florin approxequal Delta guillemotleft guillemotright ellipsis space Agrave Atilde Otilde OE oe endash emdash quotedblleft quotedblright quoteleft quoteright divide lozenge ydieresis Ydieresis fraction currency guilsinglleft guilsinglright fi fl daggerdbl periodcentered quotesinglbase quotedblbase perthousand Acircumflex Ecircumflex Aacute Edieresis Egrave Iacute Icircumflex Idieresis Igrave Oacute Ocircumflex apple Ograve Uacute Ucircumflex Ugrave dotlessi circumflex tilde macron breve dotaccent ring cedilla hungarumlaut ogonek caron";

/// Unicode of the names above that aren't in Latin-1 order (the rest are
/// found through WinAnsi, i.e. Windows-1252).
const EXTRA: &[(&str, u32)] = &[
    ("fraction", 0x2044),
    ("fi", 0xFB01),
    ("fl", 0xFB02),
    ("dotlessi", 0x131),
    ("Lslash", 0x141),
    ("lslash", 0x142),
    ("breve", 0x2D8),
    ("dotaccent", 0x2D9),
    ("ring", 0x2DA),
    ("hungarumlaut", 0x2DD),
    ("ogonek", 0x2DB),
    ("caron", 0x2C7),
    ("notequal", 0x2260),
    ("infinity", 0x221E),
    ("lessequal", 0x2264),
    ("greaterequal", 0x2265),
    ("partialdiff", 0x2202),
    ("summation", 0x2211),
    ("product", 0x220F),
    ("pi", 0x3C0),
    ("integral", 0x222B),
    ("Omega", 0x2126),
    ("radical", 0x221A),
    ("approxequal", 0x2248),
    ("Delta", 0x2206),
    ("lozenge", 0x25CA),
    ("apple", 0xF8FF),
    ("minus", 0x2212),
    ("quotesingle", 0x27),
    ("grave", 0x60),
];

pub(super) enum Base {
    Standard,
    WinAnsi,
    MacRoman,
}

fn table(s: &'static str) -> Vec<Option<&'static str>> {
    let mut v = vec![None; 32];
    v.extend(s.split(' ').map(|n| (n != ".").then_some(n)));
    v.resize(256, None);
    v
}

pub(super) fn names(base: Base) -> &'static [Option<&'static str>] {
    static S: OnceLock<[Vec<Option<&'static str>>; 3]> = OnceLock::new();
    let t = S.get_or_init(|| [table(STANDARD), table(WIN_ANSI), table(MAC_ROMAN)]);
    match base {
        Base::Standard => &t[0],
        Base::WinAnsi => &t[1],
        Base::MacRoman => &t[2],
    }
}

/// Windows-1252's 0x80-0x9F.
const CP1252_HIGH: [u32; 32] = [
    0x20AC, 0x2022, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0x2022, 0x017D, 0x2022, 0x2022, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x2022, 0x017E, 0x0178,
];

/// The Unicode value of glyph `name` (`uniXXXX`/`uXXXX[XX]` included).
pub(super) fn unicode(name: &str) -> Option<u32> {
    static MAP: OnceLock<HashMap<&'static str, u32>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for (code, n) in names(Base::WinAnsi).iter().enumerate() {
            if let Some(n) = n {
                let u = if (0x80..0xA0).contains(&code) {
                    CP1252_HIGH[code - 0x80]
                } else {
                    code as u32
                };
                m.entry(*n).or_insert(u);
            }
        }
        for &(n, u) in EXTRA {
            m.insert(n, u);
        }
        m.insert("bullet", 0x2022);
        m
    });
    if let Some(&u) = map.get(name) {
        return Some(u);
    }
    let hex = name
        .strip_prefix("uni")
        .filter(|h| h.len() == 4)
        .or_else(|| {
            name.strip_prefix('u')
                .filter(|h| (4..=6).contains(&h.len()))
        })?;
    u32::from_str_radix(hex, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables() {
        assert_eq!(names(Base::Standard)[65], Some("A"));
        assert_eq!(names(Base::Standard)[251], Some("germandbls"));
        assert_eq!(names(Base::WinAnsi)[233], Some("eacute"));
        assert_eq!(names(Base::MacRoman)[0x8E], Some("eacute"));
        assert_eq!(names(Base::MacRoman)[255], Some("caron"));
        assert_eq!(unicode("eacute"), Some(0xE9));
        assert_eq!(unicode("Euro"), Some(0x20AC));
        assert_eq!(unicode("uni0416"), Some(0x416));
    }
}
