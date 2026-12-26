//! Windows Prefetch (`NAME-HASH.pf`): proof that a program ran, with its
//! run count, the last run times (eight of them since Windows 8), the
//! volumes it touched and every file it loaded in its first ten seconds.
//! Versions 17 (XP/2003), 23 (Vista/7), 26 (8.x), 30 and 31 (10/11); Windows
//! 10 and 11 compress the file (`MAM\x04`, XPRESS Huffman), unpacked here.
//!
//! Layout checked against the published description (libyal's "Windows
//! Prefetch File format") and real Windows 11 files; shown as properties.

use std::sync::Arc;

use super::{ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{filetime_utc, le32, le64};

/// A prefetch file is some tens of KiB; refuse what claims to unpack to more.
const MAX_UNPACKED: usize = 32 << 20;
const MAX_VOLUMES: usize = 16;

fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&u)
}

fn is_compressed(head: &[u8]) -> bool {
    head.starts_with(b"MAM\x04")
}

pub fn accepts(head: &[u8], name: &str) -> bool {
    head.get(4..8) == Some(b"SCCA")
        || (is_compressed(head) && name.to_ascii_lowercase().ends_with(".pf"))
}

fn unpack(raw: &[u8]) -> Option<Vec<u8>> {
    if !is_compressed(raw) {
        return Some(raw.to_vec());
    }
    let size = le32(raw, 4)? as usize;
    if size > MAX_UNPACKED {
        return None;
    }
    // The decoder wants a little zero padding past the stream, as for WOF.
    let mut padded = raw.get(8..)?.to_vec();
    padded.extend([0; 8]);
    xpress_huffman::decompress(&padded, size).ok()
}

type Group = Vec<(String, String)>;

fn push(g: &mut Group, code: &str, v: impl Into<String>) {
    let v = v.into();
    if !v.is_empty() {
        g.push((code.into(), v));
    }
}

/// A prefetch file's content, read.
#[derive(Debug, Clone, Default)]
pub struct Prefetch {
    pub executable: String,
    pub hash: u32,
    pub version: u32,
    pub os: &'static str,
    pub run_count: u32,
    /// Naive UTC, latest first (one before Windows 8, up to eight after).
    pub last_runs: Vec<String>,
    pub volumes: Vec<PrefetchVolume>,
    /// Every file the program loaded in its first seconds, as paths.
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PrefetchVolume {
    pub path: String,
    pub created: Option<String>,
    pub serial: u32,
}

impl Prefetch {
    /// The program's own path, from the loaded files (the one whose name is
    /// the executable's), when the file lists it.
    pub fn executable_path(&self) -> Option<&str> {
        self.files.iter().map(String::as_str).find(|f| {
            f.rsplit('\\')
                .next()
                .is_some_and(|n| n.eq_ignore_ascii_case(&self.executable))
        })
    }
}

/// Reads a prefetch file (compressed or not).
pub fn read(raw: &[u8]) -> Option<Prefetch> {
    let b = unpack(raw)?;
    if b.get(4..8) != Some(b"SCCA") {
        return None;
    }
    let version = le32(&b, 0)?;
    let (last_runs, run_count_at, volume_entry) = match version {
        17 => (1, 144, 40),
        23 => (1, 152, 104),
        26 => (8, 208, 104),
        30 | 31 => (8, 208, 96),
        _ => return None,
    };
    let os = match version {
        17 => "Windows XP / 2003",
        23 => "Windows Vista / 7",
        26 => "Windows 8 / 8.1",
        30 => "Windows 10",
        _ => "Windows 11",
    };
    // XP's last run comes 8 bytes earlier than in every later version
    // (verified on a real XP SP3 file: ALG.EXE, count 3 at 0x90).
    let last_run_at = if version == 17 { 120 } else { 128 };
    let run_count = le32(&b, run_count_at)?;
    // Two Windows 10 layouts exist: the count is 8 bytes earlier in one.
    let run_count = if version >= 30 && run_count == 0 {
        le32(&b, 200)?
    } else {
        run_count
    };
    let mut out = Prefetch {
        executable: utf16(b.get(16..76)?),
        hash: le32(&b, 76)?,
        version,
        os,
        run_count,
        last_runs: (0..last_runs)
            .filter_map(|i| filetime_utc(le64(&b, last_run_at + 8 * i)?))
            .collect(),
        ..Default::default()
    };

    let (at, len) = (le32(&b, 100)? as usize, le32(&b, 104)? as usize);
    if let Some(strings) = b.get(at..at.checked_add(len)?) {
        let units: Vec<u16> = strings
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        out.files = units
            .split(|&u| u == 0)
            .map(String::from_utf16_lossy)
            .filter(|n| !n.is_empty())
            .collect();
    }

    let (vat, vcount) = (le32(&b, 108)? as usize, le32(&b, 112)? as usize);
    for i in 0..vcount.min(MAX_VOLUMES) {
        let Some(e) = b.get(vat.checked_add(i * volume_entry)?..) else {
            break;
        };
        let (off, chars) = (le32(e, 0)? as usize, le32(e, 4)? as usize);
        let path = b
            .get(vat.checked_add(off)?..)
            .and_then(|p| p.get(..chars.min(260).checked_mul(2)?))
            .map(utf16)
            .unwrap_or_default();
        out.volumes.push(PrefetchVolume {
            path,
            created: filetime_utc(le64(e, 8)?),
            serial: le32(e, 16)?,
        });
    }
    Some(out)
}

/// A volume serial as Windows writes it: `AABB-CCDD`.
pub fn serial_text(serial: u32) -> String {
    format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF)
}

pub fn parse(raw: &[u8]) -> Option<Vec<(String, Group)>> {
    let p = read(raw)?;
    let mut info = Group::new();
    push(&mut info, "executable", p.executable.clone());
    push(&mut info, "prefetchHash", format!("{:08X}", p.hash));
    push(
        &mut info,
        "prefetchVersion",
        format!("{} ({})", p.version, p.os),
    );
    push(&mut info, "runCount", p.run_count.to_string());
    for (i, t) in p.last_runs.iter().enumerate() {
        push(
            &mut info,
            if i == 0 { "lastRun" } else { "previousRun" },
            t.clone(),
        );
    }
    let mut files = Group::new();
    for f in &p.files {
        push(&mut files, "loadedFile", f.clone());
    }
    let mut volumes = Group::new();
    for v in &p.volumes {
        push(&mut volumes, "volumePath", v.path.clone());
        if let Some(d) = &v.created {
            push(&mut volumes, "volumeCreated", d.clone());
        }
        push(&mut volumes, "volumeSerial", serial_text(v.serial));
    }
    Some(
        [
            ("prefetch", info),
            ("prefetchVolumes", volumes),
            ("prefetchFiles", files),
        ]
        .into_iter()
        .filter(|(_, g)| !g.is_empty())
        .map(|(n, g)| (n.to_string(), g))
        .collect(),
    )
}

pub struct PrefetchViewer;

impl ViewerProvider for PrefetchViewer {
    fn name(&self) -> &'static str {
        "prefetch"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        accepts(head, name)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let bytes = source.read_range(0..source.len().min(MAX_UNPACKED as u64))?;
        Ok(parse(&bytes).map(|groups| {
            ViewerOutput::content(
                "prefetch",
                ViewerContent::Properties { groups },
                0,
                1,
                Vec::new(),
            )
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(buf: &mut [u8], at: usize, v: &[u8]) {
        buf[at..at + v.len()].copy_from_slice(v);
    }
    fn u16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    fn ft(unix: u64) -> [u8; 8] {
        ((unix + 11_644_473_600) * 10_000_000).to_le_bytes()
    }

    /// A version-26 file: two last runs, run count 7, one volume, two files.
    fn sample() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        w(&mut b, 0, &26u32.to_le_bytes());
        w(&mut b, 4, b"SCCA");
        w(&mut b, 16, &u16z("NOTEPAD.EXE"));
        w(&mut b, 76, &0xD8414F97u32.to_le_bytes());
        let strings: Vec<u8> = [
            u16z(r"\VOLUME{x}\WINDOWS\NOTEPAD.EXE"),
            u16z(r"\VOLUME{x}\WINDOWS\KERNEL32.DLL"),
        ]
        .concat();
        w(&mut b, 100, &0x200u32.to_le_bytes());
        w(&mut b, 104, &(strings.len() as u32).to_le_bytes());
        w(&mut b, 0x200, &strings);
        w(&mut b, 108, &0x300u32.to_le_bytes());
        w(&mut b, 112, &1u32.to_le_bytes());
        w(&mut b, 128, &ft(1_700_000_100));
        w(&mut b, 136, &ft(1_700_000_000));
        w(&mut b, 208, &7u32.to_le_bytes());
        // Volume entry: path at +0x68, 8 chars, created, serial.
        let vol = u16z(r"\VOLUME{x}");
        w(&mut b, 0x300, &0x68u32.to_le_bytes());
        w(&mut b, 0x304, &10u32.to_le_bytes());
        w(&mut b, 0x308, &ft(1_600_000_000));
        w(&mut b, 0x310, &0x1234ABCDu32.to_le_bytes());
        w(&mut b, 0x300 + 0x68, &vol);
        b
    }

    fn get<'a>(g: &'a [(String, Group)], grp: &str, code: &str) -> Vec<&'a str> {
        g.iter()
            .filter(|(n, _)| n == grp)
            .flat_map(|(_, v)| v.iter().filter(|(c, _)| c == code).map(|(_, v)| v.as_str()))
            .collect()
    }

    #[test]
    fn reads_runs_volumes_and_loaded_files() {
        let g = parse(&sample()).unwrap();
        assert_eq!(get(&g, "prefetch", "executable"), ["NOTEPAD.EXE"]);
        assert_eq!(get(&g, "prefetch", "runCount"), ["7"]);
        assert_eq!(get(&g, "prefetch", "lastRun"), ["2023-11-14 22:15:00"]);
        assert_eq!(get(&g, "prefetch", "previousRun"), ["2023-11-14 22:13:20"]);
        assert_eq!(get(&g, "prefetch", "prefetchHash"), ["D8414F97"]);
        assert_eq!(get(&g, "prefetchVolumes", "volumeSerial"), ["1234-ABCD"]);
        assert_eq!(get(&g, "prefetchFiles", "loadedFile").len(), 2);
    }

    /// Windows XP (version 17): the last run is at 0x78, the count at 0x90.
    #[test]
    fn windows_xp_files_give_their_last_run() {
        let mut b = sample();
        w(&mut b, 0, &17u32.to_le_bytes());
        w(&mut b, 128, &[0; 16]);
        w(&mut b, 120, &ft(1_700_000_100));
        w(&mut b, 144, &3u32.to_le_bytes());
        let p = read(&b).unwrap();
        assert_eq!(p.run_count, 3);
        assert_eq!(p.last_runs, ["2023-11-14 22:15:00"]);
    }

    #[test]
    fn damaged_input_never_panics() {
        let s = sample();
        for n in (0..s.len()).step_by(7) {
            let _ = parse(&s[..n]);
        }
        let mut huge = b"MAM\x04".to_vec();
        huge.extend(u32::MAX.to_le_bytes());
        huge.extend([0; 16]);
        assert!(parse(&huge).is_none());
    }

    /// `FORENSICS_WINDOWS_E01`: a Windows disk image; every
    /// `/Windows/Prefetch/*.pf` must parse (printed with `--nocapture`).
    #[test]
    #[ignore]
    fn real_prefetch_files_parse() {
        use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
        let Ok(path) = std::env::var("FORENSICS_WINDOWS_E01") else {
            return;
        };
        let image: Arc<dyn DataSource> =
            Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
        let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .unwrap()
            .unwrap();
        let registry = crate::filesystem::FileSystemRegistry::with_defaults();
        let (mut seen, mut bad) = (0, 0);
        for p in parts {
            let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
                image.clone(),
                p.start,
                p.size,
                "p".into(),
            ));
            let Ok(Some(fs)) = registry.mount(view) else {
                continue;
            };
            let Ok(list) = fs.read_dir("/Windows/Prefetch") else {
                continue;
            };
            for e in list
                .iter()
                .filter(|e| e.name.to_ascii_lowercase().ends_with(".pf"))
            {
                let src = fs
                    .open_entry(&format!("/Windows/Prefetch/{}", e.name), Some(&e.address))
                    .unwrap();
                let raw = src.read_range(0..src.len()).unwrap();
                seen += 1;
                match parse(&raw) {
                    Some(g) => println!(
                        "{} v{:?} runs={:?} last={:?} files={}",
                        e.name,
                        get(&g, "prefetch", "prefetchVersion"),
                        get(&g, "prefetch", "runCount"),
                        get(&g, "prefetch", "lastRun"),
                        get(&g, "prefetchFiles", "loadedFile").len()
                    ),
                    // A file zero-filled in the evidence itself is not a format error.
                    None if raw.iter().all(|&b| b == 0) => println!("{} is all zeros", e.name),
                    None => {
                        bad += 1;
                        println!("{} NOT PARSED", e.name);
                    }
                }
            }
        }
        println!("{seen} files, {bad} not parsed");
        assert_eq!(bad, 0);
    }
}
