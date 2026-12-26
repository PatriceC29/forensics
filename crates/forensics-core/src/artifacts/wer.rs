//! Windows Error Reporting (`Report.wer` under `...\WER\ReportArchive\<report>\`
//! and `ReportQueue\`, in `ProgramData` and in each user's `AppData\Local`):
//! a text file (UTF-16 with a byte order mark) of `key=value` lines, one per
//! crash, hang or failure Windows reported. It proves a program ran, when it
//! failed, from where, which module failed and with what code. `EventTime` is
//! a FILETIME (UTC). The signature's labels are in the system's language, so
//! they are read by position (as the dialog numbers them), never by name.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;

/// A report is some tens of kilobytes; this much is read at most.
const MAX_BYTES: u64 = 4 << 20;
/// Lines kept of the signature and of the loaded modules.
const MAX_SIG: usize = 64;

/// Whether `lower` (a lower-case path) is a report.
pub fn is_report(lower: &str) -> bool {
    lower.ends_with(".wer") && lower.contains("/wer/")
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let text = super::powershell::decode(&bytes);
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            fields.push((k.trim(), v.trim()));
        }
    }
    if !fields.iter().any(|(k, _)| *k == "EventType") {
        return Ok(Vec::new());
    }
    let get = |key: &str| {
        fields
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
            .filter(|v| !v.is_empty())
    };
    let time = |key: &str| {
        get(key)
            .and_then(|v| v.parse::<u64>().ok())
            .and_then(crate::filesystem::archive::filetime_utc)
    };
    let event_type = get("EventType");
    let app = get("NsAppName").or_else(|| get("AppName"));
    // The application's path: `AppPath`, else the third line of the dialog.
    let app_path = get("AppPath").or_else(|| get("UI[2]").filter(|p| p.contains('\\')));
    let sig = |n: usize| get(&format!("Sig[{n}].Value"));
    let crash = matches!(event_type, Some("APPCRASH" | "BEX" | "BEX64"));
    let modules = fields
        .iter()
        .filter(|(k, _)| k.starts_with("LoadedModule["))
        .count();
    // A gap in the numbering (a Sig[n] with only a Name) does not truncate the
    // list: every index up to MAX_SIG that has a Value is kept.
    let signature: Vec<String> = (0..MAX_SIG)
        .filter_map(|n| {
            let value = sig(n)?;
            let name = get(&format!("Sig[{n}].Name")).unwrap_or("");
            Some(format!("{name}: {value}"))
        })
        .collect();
    let mut a = NewArtifact {
        kind: "wer_reports".into(),
        ..Default::default()
    };
    let when = time("EventTime");
    a.occurred = when.clone();
    a.title = app.or(event_type).map(String::from);
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            a.data.insert(k.into(), v.into());
        }
    };
    put("event_time", when);
    put("upload_time", time("UploadTime"));
    put("event_type", event_type.map(String::from));
    put("crashed_app", app.map(String::from));
    put("app_path", app_path.map(String::from));
    if crash {
        put("app_version", sig(1).map(String::from));
        put("faulting_module", sig(3).map(String::from));
    }
    // The exception is in the same places for an application crash only.
    if event_type == Some("APPCRASH") {
        put("exception_code", sig(6).map(String::from));
        put("exception_offset", sig(7).map(String::from));
    }
    put("os_version", get("DynamicSig[1].Value").map(String::from));
    put("report_id", get("ReportIdentifier").map(String::from));
    put("bucket_id", get("Response.BucketId").map(String::from));
    put(
        "fatal",
        get("IsFatal").filter(|v| *v == "1").map(|_| "yes".into()),
    );
    if modules > 0 {
        a.data.insert("loaded_modules".into(), modules.into());
    }
    if !signature.is_empty() {
        a.data.insert("signature".into(), signature.into());
    }
    Ok(vec![a])
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::datasource::memory::BytesSource;

    fn rows(text: &str, utf16: bool) -> Vec<NewArtifact> {
        let bytes: Vec<u8> = if utf16 {
            std::iter::once(0xFEFFu16)
                .chain(text.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect()
        } else {
            text.as_bytes().to_vec()
        };
        let none = |_: &str| None;
        let input = Input {
            path: "/ProgramData/Microsoft/Windows/WER/ReportArchive/AppCrash_x/Report.wer",
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &none,
        };
        read(&input).unwrap()
    }

    const REPORT: &str = "Version=1\r\nEventType=APPCRASH\r\nEventTime=133444736000000000\r\nReportIdentifier=00000001\r\nNsAppName=AcroRd32.exe\r\nIsFatal=1\r\nResponse.BucketId=00000002\r\nSig[0].Name=Nom de l’application\r\nSig[0].Value=AcroRd32.exe\r\nSig[1].Name=Version\r\nSig[1].Value=23.6.20360.0\r\nSig[2].Value=65000000\r\nSig[3].Name=Module\r\nSig[3].Value=AcroRd32.dll\r\nSig[4].Value=1\r\nSig[5].Value=2\r\nSig[6].Value=c0000005\r\nSig[7].Value=00012345\r\nDynamicSig[1].Value=10.0.19045.2\r\nUI[2]=C:\\Program Files\\Adobe\\AcroRd32.exe\r\nLoadedModule[0]=a.exe\r\nLoadedModule[1]=b.dll\r\n";

    #[test]
    fn a_utf16_report_without_a_byte_order_mark_is_read_too() {
        // Windows 7's `Report.wer`: UTF-16LE straight from `Version=1`.
        let bytes: Vec<u8> = REPORT.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let none = |_: &str| None;
        let input = Input {
            path:
                "/ProgramData/Microsoft/Windows/WER/ReportQueue/NonCritical_x86_a_cab_b/Report.wer",
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &none,
        };
        let r = read(&input).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data["faulting_module"], "AcroRd32.dll");
    }

    #[test]
    fn a_report_names_the_program_and_the_failing_module() {
        assert!(is_report(
            "/programdata/microsoft/windows/wer/reportarchive/x/report.wer"
        ));
        for utf16 in [true, false] {
            let r = rows(REPORT, utf16);
            assert_eq!(r.len(), 1);
            let d = &r[0].data;
            assert_eq!(d["crashed_app"], "AcroRd32.exe");
            assert_eq!(d["faulting_module"], "AcroRd32.dll");
            assert_eq!(d["exception_code"], "c0000005");
            assert_eq!(d["exception_offset"], "00012345");
            assert_eq!(d["app_path"], "C:\\Program Files\\Adobe\\AcroRd32.exe");
            assert_eq!(d["loaded_modules"], 2);
            assert_eq!(d["fatal"], "yes");
            assert_eq!(r[0].occurred.as_deref(), Some("2023-11-14 22:13:20"));
        }
    }

    #[test]
    fn what_is_not_a_report_says_nothing_and_damage_never_panics() {
        assert!(rows("hello", true).is_empty());
        assert!(rows("", false).is_empty());
        let _ = rows(
            "EventType=\nEventTime=99999999999999999999\nSig[0].Value",
            true,
        );
    }
}
