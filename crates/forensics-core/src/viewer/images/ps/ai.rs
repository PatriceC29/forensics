//! Illustrator files of versions 3 to 8 (PostScript): when the file
//! doesn't carry Illustrator's procedure sets (a native `.ai` names them
//! and lets Illustrator supply them), its script is run with the
//! operators of the format (Adobe Illustrator File Format Specification)
//! defined here, in PostScript: paths, fill and stroke colors (gray,
//! CMYK, custom, RGB), painting, compound paths, groups, clipping groups,
//! hidden layers. Gradients are filled with the current color; text and
//! placed images are skipped (their fonts aren't in the file anyway).

/// The operators, as a PostScript dictionary pushed under the script.
pub(super) const OPERATORS: &str = r"
/_fc {0 setgray} def /_sc {0 setgray} def
/_eo false def /_cp false def /_clip false def /_hide false def
/_cpf false def /_cps false def
/m /moveto load def /l /lineto load def /L /lineto load def
/c /curveto load def /C /curveto load def
/v {currentpoint 6 2 roll curveto} def /V /v load def
/y {2 copy curveto} def /Y /y load def
/g {/_gf exch def /_fc {_gf setgray} def} def
/G {/_gs exch def /_sc {_gs setgray} def} def
/k {[5 1 roll] /_kf exch def /_fc {_kf aload pop setcmykcolor} def} def
/K {[5 1 roll] /_ks exch def /_sc {_ks aload pop setcmykcolor} def} def
/_tint {/_t exch def 4 {_t mul 4 1 roll} repeat} def
/x {exch pop _tint k} def
/X {exch pop _tint K} def
/Xa {[4 1 roll] /_rf exch def /_fc {_rf aload pop setrgbcolor} def} def
/XA {[4 1 roll] /_rs exch def /_sc {_rs aload pop setrgbcolor} def} def
/Xx {0 eq {x} {pop pop Xa} ifelse} def
/XX {0 eq {X} {pop pop XA} ifelse} def
/D {1 eq /_eo exch def} def /XR {1 eq /_eo exch def} def
/w /setlinewidth load def /j /setlinejoin load def /J /setlinecap load def
/M /setmiterlimit load def /d /setdash load def
/A {pop} def /O {pop} def /R {pop} def /i {pop} def /Ar {pop} def
/_paint {
  /_ps exch def /_pf exch def
  _cp {/_cpf _pf def /_cps _ps def} {
    _hide not {
      _pf {gsave _fc _eo {eofill} {fill} ifelse grestore} if
      _ps {gsave _sc stroke grestore} if
    } if
    _clip {_eo {eoclip} {clip} ifelse /_clip false def} if
    newpath
  } ifelse
} def
/F {true false _paint} def /f {closepath F} def
/S {false true _paint} def /s {closepath S} def
/B {true true _paint} def /b {closepath B} def
/N {false false _paint} def /n {closepath N} def
/h /closepath load def /H {} def
/W {/_clip true def} def
/*u {/_cp true def /_cpf false def /_cps false def} def
/*U {/_cp false def _cpf _cps _paint} def
/u {} def /U {} def
/q /gsave load def /Q /grestore load def
/Lb {9 {pop} repeat 0 eq /_hide exch def} def
/LB {/_hide false def} def
/Ln {pop} def
/Tx {pop} def /Tj {pop} def /TX {pop} def /Tk {pop pop} def
";

/// The script of a native Illustrator file (after its setup, before its
/// trailer), when the file has no procedure set of its own; `None`
/// otherwise (an EPS made by Illustrator runs as it is).
pub(super) fn script(ps: &[u8]) -> Option<&[u8]> {
    let head = &ps[..ps.len().min(64 * 1024)];
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let illustrator = find(head, b"Adobe Illustrator").is_some() || find(head, b"%AI").is_some();
    if !illustrator
        || find(ps, b"%%BeginProcSet").is_some()
        || find(ps, b"%%BeginResource: procset").is_some()
    {
        return None;
    }
    let start = find(ps, b"%%EndSetup").map_or(0, |p| p + 10);
    let end = find(&ps[start..], b"%%Trailer").map_or(ps.len(), |p| start + p);
    Some(&ps[start..end])
}
