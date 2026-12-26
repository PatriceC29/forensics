//! A log built here byte by byte (the layout of the specification: one
//! chunk, one record whose binary XML is a template instance), and the real
//! logs of a Windows image when `FORENSICS_WINDOWS_E01` names one.

use super::*;
use crate::datasource::memory::BytesSource;

/// Builds a chunk's binary XML with names inline.
struct Bin {
    /// The chunk so far (records start after the 512-byte header).
    c: Vec<u8>,
}

impl Bin {
    fn new() -> Self {
        Bin {
            c: vec![0; RECORDS_AT + 24],
        }
    }
    fn pos(&self) -> usize {
        self.c.len()
    }
    fn u16(&mut self, v: usize) {
        self.c.extend((v as u16).to_le_bytes());
    }
    fn u32(&mut self, v: usize) {
        self.c.extend((v as u32).to_le_bytes());
    }
    /// A name structure inline: offset field (the cursor after it), then it.
    fn inline_name(&mut self, name: &str) {
        let off = self.pos() + 4;
        self.u32(off);
        self.u32(0); // next offset
        self.u16(0); // hash
        self.u16(name.chars().count());
        for u in name.encode_utf16() {
            self.u16(u as usize);
        }
        self.u16(0);
    }
    /// `<name>` with a token and size placeholder; returns the position of
    /// the data-size field.
    fn open(&mut self, name: &str, attrs: &[(&str, Attr)]) {
        self.start(name, attrs, 0x02);
    }
    /// An empty element: its start tag ends with 0x03 instead of 0x02.
    fn open_empty(&mut self, name: &str, attrs: &[(&str, Attr)]) {
        self.start(name, attrs, 0x03);
    }
    fn start(&mut self, name: &str, attrs: &[(&str, Attr)], close: u8) {
        self.c.push(if attrs.is_empty() { 0x01 } else { 0x41 });
        self.u16(0xFFFF);
        self.u32(0);
        self.inline_name(name);
        if !attrs.is_empty() {
            let size_at = self.pos();
            self.u32(0);
            let start = self.pos();
            for (i, (an, v)) in attrs.iter().enumerate() {
                self.c.push(if i + 1 == attrs.len() { 0x06 } else { 0x46 });
                self.inline_name(an);
                match v {
                    Attr::Text(t) => self.text(t),
                    Attr::Sub(id, ty) => self.sub(*id, *ty),
                }
            }
            let len = (self.pos() - start) as u32;
            self.c[size_at..size_at + 4].copy_from_slice(&len.to_le_bytes());
        }
        self.c.push(close);
    }
    fn close(&mut self) {
        self.c.push(0x04);
    }
    fn text(&mut self, t: &str) {
        self.c.push(0x05);
        self.c.push(0x01);
        self.u16(t.chars().count());
        for u in t.encode_utf16() {
            self.u16(u as usize);
        }
    }
    fn sub(&mut self, id: usize, ty: u8) {
        self.c.push(0x0D);
        self.u16(id);
        self.c.push(ty);
    }
}

enum Attr<'a> {
    Text(&'a str),
    Sub(usize, u8),
}

/// One event: provider, EventID (a substitution), time (a substitution),
/// channel, computer and two `Data`s, one of them a substitution.
pub(crate) fn log() -> Vec<u8> {
    let user: Vec<u8> = "alice\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    log_with_user(0x01, user)
}

/// [`log`], the first `Data`'s value of type `ty`.
fn log_with_user(ty: u8, user: Vec<u8>) -> Vec<u8> {
    let mut b = Bin::new();
    b.c.extend([0x0F, 1, 1, 0]); // fragment header
                                 // The template instance: inline definition.
    b.c.push(0x0C);
    b.c.push(1);
    b.u32(0xAABBCCDD); // template id
    let def_off = b.pos() + 4;
    b.u32(def_off);
    // Definition: next offset, GUID, data size (patched), then the data.
    b.u32(0);
    b.c.extend([0x11; 16]);
    let size_at = b.pos();
    b.u32(0);
    let data_start = b.pos();
    b.c.extend([0x0F, 1, 1, 0]);
    b.open(
        "Event",
        &[(
            "xmlns",
            Attr::Text("http://schemas.microsoft.com/win/2004/08/events/event"),
        )],
    );
    b.open("System", &[]);
    b.open_empty(
        "Provider",
        &[("Name", Attr::Text("Microsoft-Windows-Security-Auditing"))],
    );
    b.open("EventID", &[]);
    b.sub(0, 0x06);
    b.close();
    b.open_empty("TimeCreated", &[("SystemTime", Attr::Sub(1, 0x11))]);
    b.open("Channel", &[]);
    b.text("Security");
    b.close();
    b.open("Computer", &[]);
    b.text("PC-A");
    b.close();
    b.open_empty("Security", &[("UserID", Attr::Sub(3, 0x13))]);
    b.close(); // System
    b.open("EventData", &[]);
    b.open("Data", &[("Name", Attr::Text("TargetUserName"))]);
    b.sub(2, 0x01);
    b.close();
    b.open("Data", &[("Name", Attr::Text("LogonType"))]);
    b.text("10");
    b.close();
    b.close(); // EventData
    b.close(); // Event
    b.c.push(0x00); // EOF
    let len = (b.pos() - data_start) as u32;
    b.c[size_at..size_at + 4].copy_from_slice(&len.to_le_bytes());
    // The values: 4 of them.
    let ft = ((1_700_000_000u64 + 11_644_473_600) * 10_000_000 + 1_234_567).to_le_bytes();
    let sid = {
        let mut s = vec![1u8, 2, 0, 0, 0, 0, 0, 5];
        s.extend(21u32.to_le_bytes());
        s.extend(1001u32.to_le_bytes());
        s
    };
    let values: [(u8, Vec<u8>); 4] = [
        (0x06, 4624u16.to_le_bytes().to_vec()),
        (0x11, ft.to_vec()),
        (ty, user),
        (0x13, sid),
    ];
    b.u32(values.len());
    for (ty, v) in &values {
        b.u16(v.len());
        b.c.push(*ty);
        b.c.push(0);
    }
    for (_, v) in &values {
        b.c.extend(v);
    }
    // The record header, the trailing size, the chunk and file headers.
    let rec_len = b.pos() - RECORDS_AT + 4;
    b.u32(rec_len);
    let mut chunk = b.c;
    chunk[RECORDS_AT..RECORDS_AT + 4].copy_from_slice(&0x2A2Au32.to_le_bytes());
    chunk[RECORDS_AT + 4..RECORDS_AT + 8].copy_from_slice(&(rec_len as u32).to_le_bytes());
    chunk[RECORDS_AT + 8..RECORDS_AT + 16].copy_from_slice(&77u64.to_le_bytes());
    let written = ((1_700_000_000u64 + 11_644_473_600) * 10_000_000).to_le_bytes();
    chunk[RECORDS_AT + 16..RECORDS_AT + 24].copy_from_slice(&written);
    let free = chunk.len();
    chunk[..8].copy_from_slice(b"ElfChnk\0");
    chunk[24..32].copy_from_slice(&77u64.to_le_bytes());
    chunk[32..40].copy_from_slice(&77u64.to_le_bytes());
    chunk[48..52].copy_from_slice(&(free as u32).to_le_bytes());
    chunk.resize(CHUNK, 0);
    let mut file = vec![0u8; FILE_HEADER];
    file[..8].copy_from_slice(b"ElfFile\0");
    file.extend(chunk);
    file
}

/// Where the (single) record of `file` stops parsing, if it does.
fn why(file: &[u8]) -> Option<(usize, &'static str)> {
    let start = FILE_HEADER;
    let chunk = &file[start..start + CHUNK];
    let size = le32(chunk, RECORDS_AT + 4).unwrap() as usize;
    parse_record_why(chunk, RECORDS_AT + 24, RECORDS_AT + size - 4).1
}

fn events(file: Vec<u8>) -> Vec<(Record, Event)> {
    let reason = why(&file);
    let e = Evtx::open(Arc::new(BytesSource::new(file))).unwrap();
    let mut out = Vec::new();
    let skipped = e.records(&mut |r| {
        let ev = r.event();
        out.push((r, ev));
        true
    });
    assert_eq!(skipped, 0, "a record was damaged or unparsed: {reason:?}");
    out
}

#[test]
fn a_template_event_is_expanded_and_its_fields_read() {
    let got = events(log());
    assert_eq!(got.len(), 1);
    let (rec, ev) = &got[0];
    assert_eq!(rec.record_id, 77);
    assert_eq!(rec.written.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(ev.provider, "Microsoft-Windows-Security-Auditing");
    assert_eq!(ev.event_id, 4624);
    assert_eq!(ev.time.as_deref(), Some("2023-11-14 22:13:20.1234567"));
    assert_eq!(ev.channel, "Security");
    assert_eq!(ev.computer, "PC-A");
    assert_eq!(ev.user_sid, "S-1-5-21-1001");
    assert_eq!(
        ev.data,
        [
            ("TargetUserName".to_string(), "alice".to_string()),
            ("LogonType".to_string(), "10".to_string())
        ]
    );
    let xml = rec.xml();
    assert!(xml.contains("<EventID>4624</EventID>"), "{xml}");
    assert!(
        xml.contains("<Data Name=\"TargetUserName\">alice</Data>"),
        "{xml}"
    );
}

/// A string array as a `Data`'s whole content is one `Data` an item, as
/// Event Viewer shows it (a classic event's strings).
#[test]
fn a_string_array_is_one_element_an_item() {
    let items: Vec<u8> = "alice\0bob\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let got = events(log_with_user(0x81, items));
    let (rec, ev) = &got[0];
    assert_eq!(
        ev.data,
        [
            ("TargetUserName".to_string(), "alice".to_string()),
            ("TargetUserName".to_string(), "bob".to_string()),
            ("LogonType".to_string(), "10".to_string())
        ]
    );
    assert!(rec
        .xml()
        .contains("<Data Name=\"TargetUserName\">bob</Data>"));
}

#[test]
fn what_is_not_a_log_is_refused() {
    assert!(Evtx::open(Arc::new(BytesSource::new(vec![0u8; 8192]))).is_err());
}

/// Damaged logs never panic or hang: prefixes and byte-flipped copies read
/// to the end (records may be skipped).
#[test]
fn damaged_logs_never_panic() {
    let good = log();
    for cut in (FILE_HEADER..good.len()).step_by(997) {
        if let Ok(e) = Evtx::open(Arc::new(BytesSource::new(good[..cut].to_vec()))) {
            e.records(&mut |r| {
                let _ = r.event();
                let _ = r.xml();
                true
            });
        }
    }
    let mut x = 0x1234_5678u32;
    for _ in 0..400 {
        let mut bad = good.clone();
        for _ in 0..12 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = FILE_HEADER + RECORDS_AT + (x as usize % 1500);
            bad[i] = (x >> 24) as u8;
        }
        if let Ok(e) = Evtx::open(Arc::new(BytesSource::new(bad))) {
            e.records(&mut |r| {
                let _ = r.event();
                true
            });
        }
    }
}

#[test]
fn values_are_rendered_by_type() {
    assert_eq!(value_text(0x08, &7u32.to_le_bytes()), "7");
    assert_eq!(value_text(0x07, &(-5i32).to_le_bytes()), "-5");
    assert_eq!(value_text(0x0D, &1u32.to_le_bytes()), "true");
    assert_eq!(value_text(0x14, &255u32.to_le_bytes()), "0xff");
    assert_eq!(value_text(0x0E, &[0xDE, 0xAD]), "DEAD");
    assert_eq!(
        value_text(
            0x81,
            &"a\0b\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        ),
        "a, b"
    );
    assert_eq!(value_text(0x88, &[1, 0, 0, 0, 2, 0, 0, 0]), "1, 2");
}

/// `FORENSICS_WINDOWS_E01`: every `.evtx` of a real Windows image reads;
/// the most frequent event ids are printed (with `--nocapture`).
#[test]
#[ignore]
fn real_logs_read() {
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
        let Ok(list) = fs.read_dir("/Windows/System32/winevt/Logs") else {
            continue;
        };
        let (mut files, mut total, mut skipped_all) = (0, 0usize, 0usize);
        for e in list
            .iter()
            .filter(|e| e.name.to_lowercase().ends_with(".evtx"))
        {
            let src: Arc<dyn DataSource> = Arc::from(
                fs.open_entry(
                    &format!("/Windows/System32/winevt/Logs/{}", e.name),
                    Some(&e.address),
                )
                .unwrap(),
            );
            let Ok(log) = Evtx::open(src) else { continue };
            files += 1;
            let mut n = 0usize;
            let mut ids: std::collections::BTreeMap<u32, usize> = Default::default();
            let mut sample = None;
            let skipped = log.records(&mut |r| {
                let ev = r.event();
                n += 1;
                *ids.entry(ev.event_id).or_default() += 1;
                if sample.is_none() && !ev.provider.is_empty() {
                    sample = Some((
                        ev.time.clone(),
                        ev.provider.clone(),
                        ev.event_id,
                        ev.channel.clone(),
                        ev.computer.clone(),
                        ev.data.iter().take(3).cloned().collect::<Vec<_>>(),
                    ));
                }
                true
            });
            total += n;
            skipped_all += skipped;
            if n > 0 {
                println!(
                    "{}: {n} records, {skipped} skipped, dirty={}, sample {:?}",
                    e.name, log.dirty, sample
                );
            }
        }
        println!("{files} logs, {total} records, {skipped_all} skipped");
    }
}
