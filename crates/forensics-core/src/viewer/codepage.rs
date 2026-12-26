//! Text of the legacy formats (dBase, Lotus 1-2-3, WordPerfect, Works) in the
//! code page their writer used: DOS OEM pages through the `oem_cp` tables,
//! Windows and Mac pages and the East Asian ones through `encoding_rs`.

use oem_cp::code_table::DECODING_TABLE_CP_MAP;

/// `bytes` read as code page `cp` (a Windows/DOS number: 437, 850, 1252,
/// 10000 for Mac Roman...); an unknown page reads as Windows-1252.
pub(crate) fn decode(bytes: &[u8], cp: u16) -> String {
    if let Some(table) = DECODING_TABLE_CP_MAP.get(&cp) {
        return table.decode_string_lossy(bytes);
    }
    let label = match cp {
        932 => "shift_jis",
        936 => "gbk",
        949 => "euc-kr",
        950 => "big5",
        10000 => "macintosh",
        10007 => "x-mac-cyrillic",
        1250..=1258 | 874 => return windows(bytes, cp),
        _ => "windows-1252",
    };
    encoding_rs::Encoding::for_label(label.as_bytes())
        .unwrap_or(encoding_rs::WINDOWS_1252)
        .decode_without_bom_handling(bytes)
        .0
        .into_owned()
}

fn windows(bytes: &[u8], cp: u16) -> String {
    encoding_rs::Encoding::for_label(format!("windows-{cp}").as_bytes())
        .unwrap_or(encoding_rs::WINDOWS_1252)
        .decode_without_bom_handling(bytes)
        .0
        .into_owned()
}
