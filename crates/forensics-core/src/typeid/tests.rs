use super::*;

#[test]
fn not_verified_from_extension_alone() {
    let t = type_from_name("photo.jpg");
    assert_eq!(t.label, "JPEG image");
    assert_eq!(t.category, "images");
    assert_eq!(t.status, TypeStatus::NotVerified);
}

#[test]
fn unrecognized_extension_is_not_verified_with_no_label() {
    let t = type_from_name("weird.qzx9");
    assert_eq!(t.category, "unknown");
    assert_eq!(t.status, TypeStatus::NotVerified);
}

#[test]
fn a_real_jpeg_named_jpg_is_confirmed() {
    let header = b"\xFF\xD8\xFF\xE0\x00\x10JFIF";
    let t = identify("photo.jpg", header);
    assert_eq!(t.label, "JPEG image");
    assert_eq!(t.status, TypeStatus::Confirmed);
}

#[test]
fn a_zip_renamed_to_jpg_is_a_mismatch() {
    let header = b"PK\x03\x04\x14\x00\x00\x00\x08\x00";
    let t = identify("photo.jpg", header);
    assert_eq!(t.status, TypeStatus::Mismatch);
    assert_eq!(t.label, "ZIP archive");
    assert_eq!(t.category, "archives");
}

#[test]
fn a_docx_confirmed_keeps_its_own_specific_label_not_zips() {
    // docx is a real zip container -- confirmed means the extension
    // catalog's own (more specific) label wins, not the signature's own
    // generic "ZIP archive".
    let header = b"PK\x03\x04\x14\x00\x00\x00\x08\x00";
    let t = identify("report.docx", header);
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "Word document");
}

#[test]
fn a_png_with_no_extension_is_newly_identified() {
    let header = b"\x89PNG\x0d\x0a\x1a\x0a";
    let t = identify("noext", header);
    assert_eq!(t.status, TypeStatus::Identified);
    assert_eq!(t.label, "PNG image");
}

#[test]
fn garbage_with_a_known_extension_is_a_mismatch_not_unknown() {
    let header = b"this is not any known file format at all, just plain garbage bytes";
    let t = identify("photo.jpg", header);
    assert_eq!(t.status, TypeStatus::Mismatch);
    // Not repeating the extension's disproved claim.
    assert_eq!(t.label, "");
}

/// Seen on a real Windows (`Prise en main de OneDrive.pdf`): a `.pdf`
/// holding nothing but zeros is not a PDF.
#[test]
fn a_zero_filled_pdf_is_a_mismatch_retyped_as_zero_filled() {
    let t = identify("Prise en main de OneDrive.pdf", &[0u8; 512]);
    assert_eq!(t.status, TypeStatus::Mismatch);
    // Type and category follow the content, not the extension.
    assert_eq!(t.label, "Zero-filled data (0x00)");
    assert_eq!(t.category, "other");
}

#[test]
fn a_mismatch_takes_the_recognized_type_and_category() {
    let t = identify("holiday.jpg", b"%PDF-1.7\n");
    assert_eq!(t.status, TypeStatus::Mismatch);
    assert_eq!(
        (t.label.as_str(), t.category.as_str()),
        ("PDF document", "documents")
    );
}

#[test]
fn garbage_with_no_extension_is_unknown_too() {
    let header = b"this is not any known file format at all, just plain garbage bytes";
    let t = identify("noext", header);
    assert_eq!(t.status, TypeStatus::Unknown);
}

#[test]
fn a_format_with_no_defined_signature_stays_not_verified() {
    // .txt has an extension-catalog entry but no row in the signature
    // catalog at all -- nothing to confirm or refute.
    let t = identify("notes.txt", b"hello world");
    assert_eq!(t.status, TypeStatus::NotVerified);
    assert_eq!(t.label, "Plain text");
}

#[test]
fn a_registry_hive_is_matched_by_exact_filename_not_extension() {
    let header = b"regf\x00\x00\x00\x00";
    let t = identify("NTUSER.DAT", header);
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.category, "registry");
}

#[test]
fn a_short_or_empty_header_never_panics() {
    // Too short for the JPEG pattern to even fit: contradicts `.jpg`,
    // never panics on an out-of-bounds slice.
    assert_eq!(identify("x.jpg", b"\xFF").status, TypeStatus::Mismatch);
    // No bytes at all: nothing to confirm or contradict.
    assert_eq!(identify("x.jpg", b"").status, TypeStatus::NotVerified);
}

/// Seen on a real Windows: a `.wim` image came out "unknown".
#[test]
fn a_wim_image_is_confirmed() {
    let mut header = b"MSWIM\0\0\0".to_vec();
    header.extend_from_slice(&[0xD0, 0, 0, 0]);
    let t = identify("install.wim", &header);
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.category, "disk_image");
    // Same container behind the .esd extension.
    assert_eq!(
        identify("install.esd", &header).status,
        TypeStatus::Confirmed
    );
}

/// Real WinSxS/Chromium families (2026-09-30), unknown to file(1)
/// too: named by content, and a `.dll` that is really a delta is a mismatch.
#[test]
fn windows_store_and_browser_cache_families_are_recognized() {
    let mut delta = vec![0xDA, 0x51, 0x02, 0xCA];
    delta.extend_from_slice(b"PA30");
    let t = identify("curl.exe", &delta);
    assert_eq!(t.status, TypeStatus::Mismatch);
    assert_eq!(t.label, "Windows delta patch (PA30)");
    let mut dcm = b"DCM\x01".to_vec();
    dcm.extend_from_slice(b"PA30");
    assert_eq!(
        identify("x.manifest", &dcm).label,
        "Windows compressed manifest (DCM)"
    );
    let cache = [0x30, 0x5C, 0x72, 0xA7, 0x1B, 0x6D, 0xFB, 0xFC, 5, 0, 0, 0];
    assert_eq!(identify("5f2a1b_0", &cache).status, TypeStatus::Identified);
    let cat = [
        0x30, 0x82, 0x26, 0xFB, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
    ];
    assert_eq!(identify("nt5.cat", &cat).status, TypeStatus::Confirmed);
    // A 16-bit NE font carries the same `MZ` stub as any executable.
    assert_eq!(
        identify("8514fix.fon", b"MZ\x90\x00").status,
        TypeStatus::Confirmed
    );
}

/// `.db` is SQLite, a Thumbs.db's OLE2, ...: the extension alone names no
/// format, so a confirmed one shows what the content is.
#[test]
fn a_confirmed_shared_extension_takes_the_contents_label() {
    let t = identify("History.db", b"SQLite format 3\0");
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "SQLite database");
    assert_eq!(t.category, "database");
    let t = identify("Thumbs.db", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "Windows thumbnail cache (Thumbs.db)");
    // Any other OLE2 named `.db` is still just a compound document.
    let t = identify("other.db", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    assert_eq!(t.label, "OLE2 Compound Document");
}

/// StarOffice 5 documents are OLE2: named by their extension, and confirmed
/// by the compound document's signature.
#[test]
fn staroffice_documents_are_identified() {
    let ole = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
    let t = identify("letter.sdw", ole);
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "StarWriter 5.x document");
    assert_eq!(
        identify("budget.sdc", ole).label,
        "StarCalc 5.x spreadsheet"
    );
    assert_eq!(type_from_name("slides.sdd").category, "presentations");
}

/// Explorer's thumbnail and icon caches are neither "databases" nor
/// unknown: named before any treatment, confirmed by their signature after
/// it, recognized when renamed.
#[test]
fn explorers_thumbnail_caches_are_identified() {
    let named = type_from_name("thumbcache_256.db");
    assert_eq!(named.label, "Windows Explorer thumbnail cache");
    assert_eq!(named.category, "windows_system");
    assert_eq!(
        type_from_name("iconcache_48.db").label,
        "Windows Explorer icon cache"
    );
    assert_eq!(
        type_from_name("thumbcache_idx.db").label,
        "Windows Explorer thumbnail cache index"
    );
    let header = b"CMMM \0\0\0\x04\0\0\0";
    let t = identify("thumbcache_256.db", header);
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.category, "windows_system");
    assert!(t.label.starts_with("Windows Explorer"), "{}", t.label);
    let idx = b"\x0c\0\x30\x20IMMM \0\0\0";
    let t = identify("thumbcache_idx.db", idx);
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "Windows Explorer thumbnail cache index");
    // Renamed: still recognized from its content.
    let t = identify("whatever.bin", header);
    assert_ne!(t.status, TypeStatus::Unknown);
    assert_eq!(t.category, "windows_system");
}

/// The browser's type filter offers the whole catalog: each type once, by
/// category then label, signature-only types included.
#[test]
fn all_types_lists_the_catalog_once() {
    let all = all_types();
    assert!(all.len() > 100, "{}", all.len());
    assert!(all.windows(2).all(|w| w[0] < w[1]));
    let pdf = type_from_name("x.pdf");
    assert!(all.contains(&(pdf.category, pdf.label)));
}

/// `.ini` has no magic number: its structure confirms it, UTF-16 included.
#[test]
fn ini_files_are_confirmed_by_their_structure() {
    let t = identify(
        "win.ini",
        b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\nmp3=wmplayer.exe ^.mp3\r\n",
    );
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "INI configuration file");
    let mut utf16 = vec![0xFF, 0xFE];
    for u in "[.ShellClassInfo]\r\nIconResource=%SystemRoot%\\system32\\imageres.dll,-112\r\n"
        .encode_utf16()
    {
        utf16.extend(u.to_le_bytes());
    }
    let t = identify("desktop.ini", &utf16);
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "Folder customization (desktop.ini)");
    // A binary `.ini`, or plain prose, is not confirmed.
    assert_ne!(
        identify("x.ini", &[0, 1, 2, 3, 0xFF, 0xFE, 9]).status,
        TypeStatus::Confirmed
    );
    assert_ne!(
        identify("x.ini", b"Hello, this is just a sentence.\nAnd another.").status,
        TypeStatus::Confirmed
    );
}

/// A text whose ninth byte falls inside a character (Cyrillic, Greek, Hebrew:
/// two bytes each) must not panic the identification (Windows 8.1 case: three
/// worker threads died on `rest[..9]`).
#[test]
fn text_with_multibyte_characters_at_the_prologue_never_panics() {
    for text in [
        "<αβγδεζηθ>",
        "<мир мир мир>",
        "<\u{5d0}\u{5d1}\u{5d2}\u{5d3}\u{5d4}>",
        "<a\u{3b1}\u{3b2}\u{3b3}\u{3b4}",
        "<!DOCTYPEα svg>",
        "<!DOCTYP\u{3b1}",
    ] {
        for name in ["a.svg", "a.txt", "a.xml", "a.html", "noext"] {
            let _ = identify(name, text.as_bytes());
        }
    }
}

/// SVG has no magic number: its root element is the signature. A `.svg` that
/// is binary data or plain text is a mismatch, not "Scalable Vector Graphics".
#[test]
fn svg_is_told_by_its_root_element() {
    let label = "Scalable Vector Graphics";
    let svg = |name: &str, bytes: &[u8]| identify(name, bytes);
    for ok in [
        &b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1\"/>"[..],
        b"\xEF\xBB\xBF  \r\n<?xml version=\"1.0\"?>\n<!-- made by hand -->\n<svg>",
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">\n<svg",
        b"<svg:svg xmlns:svg=\"http://www.w3.org/2000/svg\">",
        b"<SVG viewBox=\"0 0 1 1\">",
    ] {
        let t = svg("logo.svg", ok);
        assert_eq!((t.status, t.label.as_str()), (TypeStatus::Confirmed, label), "{ok:?}");
    }
    let mut utf16 = vec![0xFF, 0xFE];
    for u in "<?xml version=\"1.0\"?><svg>".encode_utf16() {
        utf16.extend(u.to_le_bytes());
    }
    assert_eq!(svg("a.svg", &utf16).status, TypeStatus::Confirmed);
    // Not SVG: binary data, prose, another XML, an HTML page.
    for bad in [
        &[0u8, 1, 2, 3, 0xFF, 0xD8, 0xFF, 0xE0, 9][..],
        b"Just a sentence, nothing more.\nAnd a second line.",
        b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>",
        b"<!DOCTYPE html><html><body><svg></svg></body></html>",
        b"<html><body><svg></svg></body></html>",
        b"\xC3\x28 broken utf-8 \xA0\xA1",
    ] {
        let t = svg("logo.svg", bad);
        assert_eq!(t.status, TypeStatus::Mismatch, "{bad:?}");
        assert_ne!(t.label, label, "{bad:?}");
    }
    // A header that ends inside the prologue decides nothing.
    let t = svg(
        "logo.svg",
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- a long comment that goes on and on",
    );
    assert_eq!(
        (t.status, t.label.as_str()),
        (TypeStatus::NotVerified, label)
    );
    // A picture without its extension is still recognised; prose is not.
    let t = svg("logo.dat", b"<svg width=\"2\" height=\"2\"></svg>");
    assert_eq!(
        (t.status, t.label.as_str()),
        (TypeStatus::Identified, label)
    );
    assert_ne!(svg("notes.dat", b"the <svg> tag is a word").label, label);
    assert_ne!(svg("notes", b"plain text, no markup at all").label, label);
}

/// Property lists, XML and binary: not "XML", not unknown.
#[test]
fn property_lists_are_identified_as_such() {
    let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict/></plist>";
    let t = identify("Info.plist", xml);
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "Property list (XML)");
    assert_eq!(t.category, "macos_system");
    let t = identify("com.apple.dock.plist", b"bplist00\xd1\x01\x02");
    assert_eq!(t.status, TypeStatus::Confirmed);
    assert_eq!(t.label, "Property list (binary)");
    // Renamed or extensionless: still a property list.
    let t = identify("preferences", xml);
    assert_eq!(t.status, TypeStatus::Identified);
    assert_eq!(t.label, "Property list (XML)");
    // A plain XML file named `.plist` is no property list.
    assert_ne!(
        identify("x.plist", b"<?xml version=\"1.0\"?><root/>").status,
        TypeStatus::Confirmed
    );
    assert_eq!(type_from_name("Info.plist").label, "Property list");
    let ds = identify(".DS_Store", b"\0\0\0\x01Bud1\0\0");
    assert_eq!(ds.status, TypeStatus::Confirmed);
    assert_eq!(ds.label, "Finder folder metadata (.DS_Store)");
}

/// A header of zeros is only "zero-filled" when the whole file is.
#[test]
fn zeros_up_front_are_zero_filled_only_if_nothing_follows() {
    let zeros = [0u8; 512];
    let filled = identify_checked("a.pdf", &zeros, true);
    assert_eq!(filled.label, "Zero-filled data (0x00)");
    let after = identify_checked("a.pdf", &zeros, false);
    assert_ne!(after.label, "Zero-filled data (0x00)");
    assert_eq!(after.status, TypeStatus::Mismatch);
    // No extension to contradict: simply unknown, not zero-filled.
    let anon = identify_checked("blob", &zeros, false);
    assert_eq!(anon.status, TypeStatus::Unknown);
}

#[test]
fn content_is_zero_looks_past_the_header() {
    use crate::datasource::memory::BytesSource;
    let never = || false;
    let mut data = vec![0u8; 3 << 20];
    assert!(content_is_zero(
        &BytesSource::new(data.clone()),
        true,
        &never
    ));
    *data.last_mut().unwrap() = 1;
    assert!(!content_is_zero(&BytesSource::new(data), true, &never));
    // Cancelled: not claimed.
    let zeros = BytesSource::new(vec![0u8; 3 << 20]);
    assert!(!content_is_zero(&zeros, true, &|| true));
    // Larger than the full check: read whole when random access, else never.
    let mut big = vec![0u8; (ZERO_FULL_CHECK_MAX + (1 << 20)) as usize];
    assert!(content_is_zero(
        &BytesSource::new(big.clone()),
        true,
        &never
    ));
    assert!(!content_is_zero(
        &BytesSource::new(big.clone()),
        false,
        &never
    ));
    // One byte between where probes would have looked: not zero-filled.
    big[(128 << 10) + 1] = 1;
    assert!(!content_is_zero(&BytesSource::new(big), true, &never));
}

#[test]
fn ntfs_upcase_table_is_not_a_windows_icon() {
    // $UpCase starts 0x0000, 0x0001, 0x0002...: the bytes of an icon header
    // (reserved, type 1, count) until its first entry is read.
    let upcase: Vec<u8> = (0u16..64).flat_map(|c| c.to_le_bytes()).collect();
    let t = identify("$UpCase", &upcase);
    assert_ne!(t.category, "images", "{t:?}");
    assert_eq!(
        type_from_name("$UpCase").label,
        "NTFS upcase table ($UpCase)"
    );
    // A real icon (one 16x16 entry) still is one.
    let mut ico = vec![0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0];
    ico.extend_from_slice(&[0; 20]);
    assert_eq!(identify("favicon.ico", &ico).status, TypeStatus::Confirmed);
}

/// A symbolic link is a link whatever its name: `zip.svg` pointing at `zip`
/// holds seven bytes of text, not a picture.
#[test]
fn a_symbolic_link_is_not_typed_by_its_name() {
    let t = symlink_type();
    assert_eq!(
        (t.label.as_str(), t.status),
        ("Symbolic link", TypeStatus::Identified)
    );
    assert!(is_symlink(&["hidden", "symlink"]));
    assert!(!is_symlink(&["hidden"]));
    assert!(!is_symlink(&[]));
}
