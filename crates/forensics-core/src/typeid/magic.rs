//! Second opinion from the full `file`(1) rule set (file/file's own magic
//! source, precompiled by `magic-db`, run by `pure-magic` -- memory-safe
//! Rust, unlike C libmagic, which matters for a parser fed untrusted
//! evidence). Only ever *added* on top of this module's own catalog, for
//! what that catalog cannot say: a result with nothing to check
//! (`NotVerified`), nothing recognized (`Unknown`), or content contradicting
//! the extension without being recognized (`Mismatch`, blank type).
//!
//! **Accepted only when two independent clues agree** -- measured on a real
//! case (186 865 files, 2026-09-30): short rules fire on
//! compressed or random data (OpenPGP keys on WOF-compressed streams, Targa
//! images on `.blf` logs -- the real `file` says the same), and pure-magic
//! still differs from libmagic in a few places ("CMP archive", "iAPX 286",
//! "G3 FAX", where the real `file` says text/data). So a result counts only
//! if (a) its own extension list includes the file's extension, or (b) it
//! is text. It never creates a `Mismatch`: deciding "this is not what its
//! name says" stays with the curated catalog.

use std::sync::OnceLock;

use pure_magic::MagicDb;

use super::{extension_of, TypeInfo, TypeStatus};

/// Bytes read for this pass: text classification looks further than a
/// signature (JSON/XML detection needs more than 512 bytes -- measured,
/// 97 % of answers are already the same at 512 bytes).
pub const MAGIC_READ_LEN: usize = 16 * 1024;

/// Stack every thread calling [`refine`] needs. pure-magic evaluates rules
/// recursively (depth capped at 50 by its own `MAX_RECURSION`, so bounded),
/// and a real input needs more than the 2 MiB a spawned thread gets by
/// default in a debug build: a 262-byte Windows credential-vault schema
/// (`.vsch`) overflowed it and aborted the whole app (2026-09-30; measured
/// 2-3 MiB in debug, under 256 KiB in release). Generous on purpose -- only
/// the pages actually touched are ever committed.
pub const MAGIC_STACK_SIZE: usize = 32 * 1024 * 1024;

fn db() -> Option<&'static MagicDb> {
    static DB: OnceLock<Option<MagicDb>> = OnceLock::new();
    DB.get_or_init(|| {
        magic_db::load()
            .map_err(|e| tracing::warn!("file(1) rule set unavailable: {e}"))
            .ok()
    })
    .as_ref()
}

/// Whether [`refine`] can add anything to `info`.
pub fn wants_refinement(info: &TypeInfo) -> bool {
    match info.status {
        TypeStatus::NotVerified | TypeStatus::Unknown => true,
        TypeStatus::Mismatch => info.label.is_empty(),
        TypeStatus::Confirmed | TypeStatus::Identified => false,
    }
}

/// `info` (from [`super::identify`]) improved by `file`(1)'s rules on
/// `content` (the file's first [`MAGIC_READ_LEN`] bytes) -- or unchanged.
/// **Call it on a thread with [`MAGIC_STACK_SIZE`] of stack** (a stack
/// overflow aborts the process; nothing can catch it).
pub fn refine(name: &str, info: TypeInfo, content: &[u8]) -> TypeInfo {
    if content.is_empty() || !wants_refinement(&info) {
        return info;
    }
    let Some(db) = db() else { return info };
    let ext = extension_of(name);
    let Ok(m) = db.first_magic_slice(content, ext.as_deref()) else {
        return info;
    };
    // No `is_default()` check: text is pure-magic's fallback answer too,
    // and a plain "data" fallback neither confirms nor is text.
    let confirms = ext
        .as_deref()
        .is_some_and(|e| m.extensions().iter().any(|x| x.eq_ignore_ascii_case(e)));
    let mime = m.mime_type();
    let message = m.message();
    // Both must say text: on text content, pure-magic keeps a weak binary
    // rule's message ("CMP archive data", "iAPX 286 executable") while
    // reporting `text/plain` -- 800+ such files on a real Windows.
    let is_text = (mime.starts_with("text/") || mime == "application/json")
        && message.to_ascii_lowercase().contains("text");
    let category = |current: &str| {
        if current == super::UNKNOWN_CATEGORY {
            category_of_mime(mime).to_string()
        } else {
            current.to_string()
        }
    };
    match info.status {
        // Our own label is the more specific one here (a `.json` stays
        // "JSON document"); file(1) only supplies the check we lacked.
        TypeStatus::NotVerified if confirms => TypeInfo {
            status: TypeStatus::Confirmed,
            ..info
        },
        // Content our catalog doesn't know, but that really is a format of
        // this extension (an InstallShield `.cab`, not a Microsoft one).
        TypeStatus::Mismatch | TypeStatus::Unknown if confirms => TypeInfo {
            label: short_label(&message, mime),
            category: category(&info.category),
            status: TypeStatus::Confirmed,
        },
        TypeStatus::Unknown if is_text => TypeInfo {
            label: short_label(&message, mime),
            category: category(&info.category),
            status: TypeStatus::Identified,
        },
        _ => info,
    }
}

/// file(1)'s description up to its first detail (`"ASCII text, with CRLF
/// line terminators"` -> `"ASCII text"`). A programming-language guess on
/// plain text (`text/x-c`, `text/x-rust`, ...) is a heuristic -- it named
/// real `.qml` files "Rust source" -- so it is reported as plain text.
fn short_label(message: &str, mime: &str) -> String {
    if mime.starts_with("text/x-") {
        return "Text".to_string();
    }
    let head = message.split(',').next().unwrap_or(message);
    let clean: String = head.chars().filter(|c| !c.is_control()).collect();
    clean.trim().chars().take(80).collect()
}

fn category_of_mime(mime: &str) -> &'static str {
    match mime.split('/').next().unwrap_or("") {
        "image" => "images",
        "audio" => "audio",
        "video" => "video",
        "font" => "font",
        "text" => "text",
        _ if mime == "application/json" => "text",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typeid::identify;

    fn run(name: &str, content: &[u8]) -> TypeInfo {
        let (name, content) = (name.to_string(), content.to_vec());
        std::thread::Builder::new()
            .stack_size(MAGIC_STACK_SIZE)
            .spawn(move || {
                refine(
                    &name,
                    identify(&name, &content[..content.len().min(512)]),
                    &content,
                )
            })
            .unwrap()
            .join()
            .unwrap()
    }

    /// Real file (a stock Windows credential-vault schema): its
    /// evaluation overflowed a default 2 MiB debug-build thread stack and
    /// aborted the app. Must complete within `MAGIC_STACK_SIZE`.
    #[test]
    fn a_deeply_recursive_input_fits_the_documented_stack() {
        let t = run("3CCD5499.vsch", &hex(VSCH));
        assert_eq!(t.status, TypeStatus::Unknown);
    }

    const VSCH: &str = "010000009954cd3ca887104ba215608888dd3b55000000000a00000040000000570069006e0064006f007700730020005700650062002000500061007300730077006f00720064002000430072006500640065006e007400690061006c00000001000000070000000400000000000000020000000700000004000000000000000300000007000000000000000000000007006400000008000000080000000000000065000000080000000800000000000000660000000800000008000000000000006700000008000000080000000000000068000000080000000800000000000000690000000800000008000000000000006a00000008000000080000000000000000000000";

    #[test]
    fn plain_text_formats_get_verified() {
        let t = run(
            "settings.json",
            b"{\n  \"a\": [1, 2, 3],\n  \"b\": \"x\"\n}\n",
        );
        assert_eq!(t.status, TypeStatus::Confirmed);
        assert_eq!(t.label, "JSON document");
    }

    #[test]
    fn unknown_text_is_identified_as_text() {
        let t = run(
            "descript.ion",
            b"readme.txt Notes about this folder\r\nsetup.exe Installer\r\n",
        );
        assert_eq!(t.status, TypeStatus::Identified);
        assert_eq!(t.category, "text");
        assert!(t.label.contains("text"), "{}", t.label);
    }

    /// Real bytes: file(1) calls this `.blf` a Targa image and
    /// this extensionless WOF stream an OpenPGP key -- neither is accepted.
    #[test]
    fn a_short_rule_firing_on_binary_data_is_ignored() {
        let blf = hex("1500010002000200000000004b824cc6010000000000000000000000ffffffff00000000ffffffff7000000000000000");
        let t = run("$TxfLog.blf", &blf);
        assert_eq!(t.status, TypeStatus::Unknown);
        let wof = hex("96110000e12300002135000064657575777577766777877799889989989979a8b57677a8a789bab9b9aacaaa99c999ab");
        assert_eq!(run(":WofCompressedData", &wof).status, TypeStatus::Unknown);
    }

    /// Real text (a Cinebench result file) that pure-magic calls
    /// "CMP archive data" while reporting `text/plain`: not taken.
    #[test]
    fn a_binary_rules_message_on_text_is_not_taken() {
        let t = run(
            "results",
            b"COMMENT=MAXON CINEBENCH is based on the high performance animation\r\r\n\
              COMMENT=These are your MAXON CINEBENCH R23 results.\r\r\n",
        );
        assert!(!t.label.contains("CMP"), "{}", t.label);
    }

    #[test]
    fn never_overrides_the_catalogs_own_verdicts() {
        // Confirmed by our catalog: untouched.
        let t = run("photo.jpg", b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00");
        assert_eq!(
            (t.status, t.label.as_str()),
            (TypeStatus::Confirmed, "JPEG image")
        );
        // A recognized mismatch stays one.
        let t = run("holiday.jpg", b"%PDF-1.7\n");
        assert_eq!(t.status, TypeStatus::Mismatch);
        assert_eq!(t.label, "PDF document");
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
