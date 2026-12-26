# Fallback fonts

Fonts the PDF and PostScript renderers (`viewer/images/fonts.rs`) draw
text with when a file doesn't embed its own -- never the platform's. Each
`.z` file is the font compressed with zlib, unaltered otherwise.

| Files | Source | License |
|---|---|---|
| `Liberation{Sans,Serif,Mono}-*.ttf.z` | Liberation Fonts 2.1.5 (metric-compatible with Arial/Helvetica, Times New Roman/Times, Courier New/Courier) | SIL OFL 1.1, `LICENSE-Liberation.txt` |
| `DejaVuSans.ttf.z` | DejaVu Fonts 2.37 (Latin, Greek, Cyrillic, Hebrew, symbols, dingbats) | Bitstream Vera / public domain, `LICENSE-DejaVu.txt` |
| `NotoSans-<script>.ttf.z` | Noto (google/fonts, `ofl/`), variable fonts instanced at wght=400 wdth=100 with fontTools | SIL OFL 1.1, `LICENSE-Noto.txt` |
| `NotoSans-korean.ttf.z` | Noto Sans KR (google/fonts), instanced at wght=400 and reduced to its Hangul ranges with fontTools (CJK ideographs come from Droid) | SIL OFL 1.1, `LICENSE-Noto.txt` |
| `DroidSansFallbackFull.ttf.z` | Android Open Source Project (CJK ideographs, kana) | Apache 2.0, `LICENSE-Apache-2.0.txt` |
