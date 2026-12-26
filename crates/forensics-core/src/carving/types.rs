//! The types of file the carving can give, by **category** (the slugs of the
//! file browser's type filter: `fileTypeCategory.<slug>`). A type is what a
//! validator reports (`Found::kind`, the folder a file is listed in); the
//! format that finds it is named so the search looks for a format's headers
//! only when one of its types is wanted.

pub(crate) struct Kind {
    /// The folder, as the validators report it.
    pub kind: &'static str,
    /// Shown as is (a product or format name, never translated).
    pub label: &'static str,
    /// The extensions its files are given.
    pub extensions: &'static str,
    pub category: &'static str,
    /// The [`super::formats::Format::name`] that finds it.
    pub format: &'static str,
}

const fn k(
    kind: &'static str,
    label: &'static str,
    extensions: &'static str,
    category: &'static str,
    format: &'static str,
) -> Kind {
    Kind {
        kind,
        label,
        extensions,
        category,
        format,
    }
}

pub(crate) static KINDS: &[Kind] = &[
    k("jpeg", "JPEG", "jpg", "images", "JPEG"),
    k("png", "PNG", "png", "images", "PNG"),
    k("gif", "GIF", "gif", "images", "GIF"),
    k("bmp", "BMP", "bmp", "images", "BMP"),
    k("ras", "Sun raster", "ras", "images", "Sun raster"),
    k("tiff", "TIFF", "tif", "images", "TIFF"),
    k("cr2", "Canon RAW (CR2)", "cr2", "images", "TIFF"),
    k("psd", "Photoshop", "psd, psb", "images", "PSD"),
    k("ico", "ICO / CUR", "ico, cur", "images", "ICO"),
    k("heic", "HEIC / HEIF", "heic", "images", "MP4"),
    k("pdf", "PDF", "pdf", "documents", "PDF"),
    k("doc", "Word 97-2003", "doc", "documents", "OLE"),
    k("docx", "Word (OOXML)", "docx", "documents", "ZIP"),
    k("odt", "OpenDocument Text", "odt", "documents", "ZIP"),
    k("odg", "OpenDocument Draw", "odg", "documents", "ZIP"),
    k("vsd", "Visio", "vsd", "documents", "OLE"),
    k("ole", "OLE (autre)", "ole", "documents", "OLE"),
    k("rtf", "RTF", "rtf", "documents", "RTF"),
    k("ps", "PostScript", "ps", "documents", "PostScript"),
    k("eps", "EPS", "eps", "documents", "PostScript"),
    k("xls", "Excel 97-2003", "xls", "spreadsheets", "OLE"),
    k("xlsx", "Excel (OOXML)", "xlsx", "spreadsheets", "ZIP"),
    k("ods", "OpenDocument Calc", "ods", "spreadsheets", "ZIP"),
    k("ppt", "PowerPoint 97-2003", "ppt", "presentations", "OLE"),
    k("pptx", "PowerPoint (OOXML)", "pptx", "presentations", "ZIP"),
    k("odp", "OpenDocument Impress", "odp", "presentations", "ZIP"),
    k("html", "HTML", "html", "web", "HTML"),
    k("zip", "ZIP", "zip", "archives", "ZIP"),
    k("jar", "Java (JAR)", "jar", "archives", "ZIP"),
    k("apk", "Android (APK)", "apk", "archives", "ZIP"),
    k("gz", "gzip", "gz", "archives", "gzip"),
    k("tar", "tar", "tar", "archives", "tar"),
    k("7z", "7-Zip", "7z", "archives", "7z"),
    k("rar", "RAR", "rar", "archives", "RAR"),
    k("bz2", "bzip2", "bz2", "archives", "bzip2"),
    k("xz", "xz", "xz", "archives", "xz"),
    k("wav", "WAV", "wav", "audio", "RIFF"),
    k("au", "Sun audio", "au", "audio", "Sun audio"),
    k("mp3", "MP3", "mp3", "audio", "MP3"),
    k("ogg", "Ogg (Vorbis, Opus)", "ogg", "audio", "Ogg"),
    k("m4a", "MPEG-4 audio", "m4a", "audio", "MP4"),
    k("avi", "AVI", "avi", "video", "RIFF"),
    k("mp4", "MPEG-4", "mp4", "video", "MP4"),
    k("mov", "QuickTime", "mov", "video", "MP4"),
    k("3gp", "3GP", "3gp", "video", "MP4"),
    k("mkv", "Matroska", "mkv", "video", "Matroska"),
    k("webm", "WebM", "webm", "video", "Matroska"),
    k("msg", "Outlook (MSG)", "msg", "email", "OLE"),
    k("sqlite", "SQLite", "sqlite", "database", "SQLite"),
    k("elf", "ELF", "elf, so, o, core", "executable", "ELF"),
    k("exe", "Windows (PE)", "exe", "executable", "PE"),
    k("dll", "Windows DLL", "dll", "executable", "PE"),
    k("epub", "EPUB", "epub", "ebook", "ZIP"),
    k(
        "evtx",
        "Windows event log",
        "evtx",
        "windows_system",
        "EVTX",
    ),
    k("lnk", "Windows shortcut", "lnk", "windows_system", "LNK"),
    k("hive", "Registry hive", "hiv", "registry", "regf"),
];

/// The kinds of the format named `format`.
pub(crate) fn of_format(format: &str) -> impl Iterator<Item = &'static Kind> + '_ {
    KINDS.iter().filter(move |k| k.format == format)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn the_catalog_is_consistent_with_the_formats() {
        let formats: HashSet<_> = super::super::formats::FORMATS
            .iter()
            .map(|f| f.name)
            .collect();
        let mut seen = HashSet::new();
        for k in KINDS {
            assert!(formats.contains(k.format), "{} names no format", k.kind);
            assert!(seen.insert(k.kind), "{} twice", k.kind);
        }
        // Every format is the owner of at least one type.
        for f in &formats {
            assert!(of_format(f).next().is_some(), "{f} has no type");
        }
    }
}
