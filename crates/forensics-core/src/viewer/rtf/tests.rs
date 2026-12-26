use super::*;

fn text_of(rtf: &str) -> String {
    let p = parse(rtf.as_bytes());
    let mut out = String::new();
    for b in &p.blocks {
        match b {
            Block::Paragraph { runs } | Block::Heading { runs, .. } => {
                out.push_str(&runs.iter().map(|r| r.text.as_str()).collect::<String>());
                out.push('\n');
            }
            Block::Table { rows } => {
                for r in rows {
                    out.push_str(&format!("[{}]\n", r.join("|")));
                }
            }
            Block::Section { title } => out.push_str(&format!("# {title}\n")),
            Block::PageBreak => out.push_str("---\n"),
        }
    }
    out
}

#[test]
fn text_accents_and_formatting() {
    let rtf = r"{\rtf1\ansi\ansicpg1252\deff0{\fonttbl{\f0\fnil Times New Roman;}}{\colortbl;\red0\green0\blue0;}
\pard Un \b gras\b0  et \i italique\i0  caf\'e9 \u8364? \par Deuxi\'e8me ligne\par}";
    assert_eq!(
        text_of(rtf),
        "Un gras et italique café € \nDeuxième ligne\n"
    );
    let p = parse(rtf.as_bytes());
    let Block::Paragraph { runs } = &p.blocks[0] else {
        panic!()
    };
    assert!(runs.iter().any(|r| r.bold && r.text == "gras"));
    assert!(runs.iter().any(|r| r.italic && r.text == "italique"));
}

#[test]
fn tables_headers_and_notes_are_kept_apart() {
    let rtf = r"{\rtf1\ansi{\header Page header}\trowd\cellx1000\cellx2000
\intbl A\cell B\cell\row\trowd\cellx1000\cellx2000\intbl C\cell D\cell\row
\pard After{\footnote A note}\par}";
    let t = text_of(rtf);
    assert_eq!(
        t,
        "[A|B]\n[C|D]\nAfter\n# headersFooters\nPage header\n# notes\nA note\n"
    );
}

#[test]
fn destinations_pictures_and_fields_are_handled() {
    let rtf = r"{\rtf1{\*\generator Msftedit}{\pict\wmetafile8 0102030405}{\field{\*\fldinst HYPERLINK http://x}{\fldrslt the link}} text\bin3 abc more\par}";
    assert_eq!(text_of(rtf), "the link text more\n");
}

#[test]
fn info_becomes_properties() {
    let rtf = r"{\rtf1{\info{\title A title}{\author Someone}{\creatim\yr2020\mo3\dy4\hr5\min6}}Body\par}";
    let p = parse(rtf.as_bytes());
    let get = |k: &str| {
        p.properties
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get("title"), Some("A title"));
    assert_eq!(get("creator"), Some("Someone"));
    assert_eq!(get("created"), Some("2020-03-04 05:06"));
}

#[test]
fn unicode_fallbacks_are_skipped() {
    // \uc2: the two bytes after the unit are the fallback.
    assert_eq!(text_of(r"{\rtf1\uc2\u233\'e9\'e9x\par}"), "éx\n");
    // The default is one.
    assert_eq!(text_of(r"{\rtf1\u233? y\par}"), "é y\n");
}

#[test]
fn surrogate_pairs_join() {
    // U+1F600 as \u-10179 \u-8704 (D83D DE00).
    assert_eq!(text_of(r"{\rtf1\u-10179?\u-8704?\par}"), "\u{1F600}\n");
}

#[test]
fn a_font_names_its_code_page() {
    // Font 1 is Cyrillic (fcharset 204): \'cf\'f0 is "Пр" in Windows-1251.
    let rtf = r"{\rtf1\ansi\ansicpg1252{\fonttbl{\f0\fcharset0 Arial;}{\f1\fcharset204 Arial;}}\f1\'cf\'f0\f0 \'e9\par}";
    assert_eq!(text_of(rtf), "Прé\n");
}

#[test]
fn damaged_files_never_panic_and_show_what_was_read() {
    let good = r"{\rtf1\ansi{\fonttbl{\f0 Arial;}}Hello {\b world}\par Second\par}"
        .as_bytes()
        .to_vec();
    let mut seed = 0x9E3779B9u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize
    };
    for round in 0..300 {
        let mut f = good.clone();
        if round % 2 == 0 {
            f.truncate(next() % good.len());
        } else {
            for _ in 0..1 + next() % 6 {
                let at = next() % f.len();
                f[at] = next() as u8;
            }
        }
        let _ = parse(&f);
    }
    // Cut inside the second paragraph: the first is shown, said damaged.
    let cut = &good[..good.len() - 8];
    let p = parse(cut);
    assert!(p.damaged);
    assert!(text_of(std::str::from_utf8(cut).unwrap()).starts_with("Hello world\n"));
    // Deeply nested groups stop at the cap.
    let deep = format!("{{\\rtf1 {}x", "{".repeat(5000));
    assert!(parse(deep.as_bytes()).damaged);
}

#[test]
fn only_rtf_is_accepted() {
    assert!(is_rtf(b"{\\rtf1\\ansi"));
    assert!(is_rtf(b"\xEF\xBB\xBF  {\\rtf1"));
    assert!(!is_rtf(b"Plain text"));
    assert!(!is_rtf(b"{\\rtx"));
}
