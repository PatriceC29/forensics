//! Remote Desktop connection files (`.rdp`, most often `Default.rdp` beside
//! `Documents` -- Windows writes it there when a connection is saved from the
//! Remote Desktop Connection dialog, and a user can save any number of named
//! `.rdp` files elsewhere): one line per setting, `key:type:value`
//! (`type` is `s` text, `i` a number, `b` binary, base64). The format is
//! Microsoft's own, documented ("RDP file settings" on `learn.microsoft.com`);
//! every key the file does not set is simply absent, so the columns below are
//! read as present or not, never defaulted.
//!
//! What matters to an investigation: the server connected to (`full address`),
//! who as (`username`, `domain`), and whether the session shared the local
//! drives, printer, clipboard or smart card with it -- a path data left the
//! machine by, or a way a remote one reached in.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;

/// A file is some kilobytes; this much is read at most.
const MAX_BYTES: u64 = 1 << 20;

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let text = super::powershell::decode(&bytes);
    let mut settings: Vec<(&str, &str)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        // `type:value`, the type (s/i/b) dropped: every value is kept as text.
        let Some((_, value)) = rest.split_once(':') else {
            continue;
        };
        settings.push((key.trim(), value.trim()));
    }
    if settings.is_empty() {
        return Ok(Vec::new());
    }
    let get = |k: &str| {
        settings
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(k))
            .map(|(_, v)| *v)
            .filter(|v| !v.is_empty())
    };
    // `0` is "off" for every redirection flag the file can set.
    let on = |k: &str| get(k).is_some_and(|v| v != "0").then_some("yes");
    let mut a = NewArtifact {
        kind: "rdp_connections".into(),
        ..Default::default()
    };
    a.title = get("full address").map(String::from);
    let mut put = |k: &str, v: Option<&str>| {
        if let Some(v) = v {
            a.data.insert(k.into(), v.to_string().into());
        }
    };
    put("server", get("full address"));
    put("gateway_server", get("gatewayhostname"));
    put("username", get("username"));
    put("domain", get("domain"));
    put("redirect_drives", on("redirectdrives"));
    put("redirect_printers", on("redirectprinters"));
    put("redirect_clipboard", on("redirectclipboard"));
    put("redirect_smart_cards", on("redirectsmartcards"));
    put("drives_to_redirect", get("drivestoredirect"));
    put("alternate_shell", get("alternate shell"));
    put("shell_working_directory", get("shell working directory"));
    put("screen_width", get("desktopwidth"));
    put("screen_height", get("desktopheight"));
    Ok(vec![a])
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::datasource::memory::BytesSource;

    const SAMPLE: &str = "screen mode id:i:2\r\ndesktopwidth:i:1920\r\ndesktopheight:i:1080\r\nfull address:s:192.168.1.50\r\nusername:s:ADMIN\\Administrator\r\ndomain:s:ADMIN\r\nredirectdrives:i:1\r\nredirectprinters:i:0\r\nredirectclipboard:i:1\r\nredirectsmartcards:i:0\r\ndrivestoredirect:s:C:;\r\ngatewayhostname:s:gw.example.org\r\nalternate shell:s:cmd.exe /c whoami\r\nshell working directory:s:C:\\Windows\\Temp\r\n";

    fn rows(text: &str) -> Vec<NewArtifact> {
        let none = |_: &str| None;
        let input = Input {
            path: "/Users/u/Documents/Default.rdp",
            source: Arc::new(BytesSource::new(text.as_bytes().to_vec())),
            sibling: &none,
        };
        read(&input).unwrap()
    }

    #[test]
    fn a_connection_file_names_its_server_and_redirections() {
        let r = rows(SAMPLE);
        assert_eq!(r.len(), 1);
        let d = &r[0].data;
        assert_eq!(d["server"], "192.168.1.50");
        assert_eq!(r[0].title.as_deref(), Some("192.168.1.50"));
        assert_eq!(d["username"], "ADMIN\\Administrator");
        assert_eq!(d["domain"], "ADMIN");
        assert_eq!(d["redirect_drives"], "yes");
        assert_eq!(d["redirect_clipboard"], "yes");
        // A flag set to 0 is off, not shown as "yes".
        assert!(!d.contains_key("redirect_printers"));
        assert!(!d.contains_key("redirect_smart_cards"));
        assert_eq!(d["drives_to_redirect"], "C:;");
        assert_eq!(d["gateway_server"], "gw.example.org");
        assert_eq!(d["alternate_shell"], "cmd.exe /c whoami");
        assert_eq!(d["shell_working_directory"], "C:\\Windows\\Temp");
        assert_eq!(d["screen_width"], "1920");
    }

    #[test]
    fn a_utf16_file_is_read_too() {
        let utf16: Vec<u8> = std::iter::once(0xFEFFu16)
            .chain(SAMPLE.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        let none = |_: &str| None;
        let input = Input {
            path: "/Users/u/Documents/Default.rdp",
            source: Arc::new(BytesSource::new(utf16)),
            sibling: &none,
        };
        let r = read(&input).unwrap();
        assert_eq!(r[0].data["server"], "192.168.1.50");
    }

    #[test]
    fn what_is_not_a_connection_file_says_nothing_and_damage_never_panics() {
        assert!(rows("").is_empty());
        assert!(rows("not a key value file at all").is_empty());
        // A line with no second colon is skipped, not an error.
        assert!(rows("onlyonecolon:value\r\n").is_empty());
    }
}
