//! Message tables, manifests and texts built here (invented providers and
//! texts), and the real ones of a Windows image (`FORENSICS_WINDOWS_E01`).

use super::*;
use crate::datasource::memory::BytesSource;
use crate::pe::testing::pe_with;

/// A message table of `(number, text)`, numbers consecutive from the first.
fn table(first: u32, texts: &[&str]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(1u32.to_le_bytes());
    b.extend(first.to_le_bytes());
    b.extend((first + texts.len() as u32 - 1).to_le_bytes());
    b.extend(16u32.to_le_bytes());
    for t in texts {
        let mut text: Vec<u8> = t
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        while !text.len().is_multiple_of(4) {
            text.push(0);
        }
        b.extend(((text.len() + 4) as u16).to_le_bytes());
        b.extend(1u16.to_le_bytes());
        b.extend(text);
    }
    b
}

const GUID_BYTES: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
];
const GUID: &str = "{04030201-0605-0807-090a-0b0c0d0e0f10}";

/// A manifest of one provider with events `(id, version, message)`.
fn crim(events: &[(u16, u8, u32)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(b"CRIM");
    b.extend(0u32.to_le_bytes());
    b.extend(3u16.to_le_bytes());
    b.extend(1u16.to_le_bytes());
    b.extend(1u32.to_le_bytes());
    b.extend(GUID_BYTES);
    b.extend(36u32.to_le_bytes());
    // WEVT at 36: one descriptor, to EVNT at 36 + 20 + 8.
    b.extend(b"WEVT");
    b.extend(0u32.to_le_bytes());
    b.extend(0xFFFF_FFFFu32.to_le_bytes());
    b.extend(1u32.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b.extend(64u32.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b.extend(b"EVNT");
    b.extend(0u32.to_le_bytes());
    b.extend((events.len() as u32).to_le_bytes());
    b.extend(0u32.to_le_bytes());
    for &(id, version, message) in events {
        let mut e = vec![0u8; 48];
        e[..2].copy_from_slice(&id.to_le_bytes());
        e[2] = version;
        e[16..20].copy_from_slice(&message.to_le_bytes());
        b.extend(e);
    }
    let len = b.len() as u32;
    b[4..8].copy_from_slice(&len.to_le_bytes());
    b
}

#[test]
fn texts_and_manifests_are_read() {
    let mut texts = HashMap::new();
    message_table(
        &table(0xB000_1000, &["Un compte s'est connecté.\r\n", "Deux\r\n"]),
        &mut texts,
    );
    assert_eq!(texts[&0xB000_1000], "Un compte s'est connecté.\r\n");
    assert_eq!(texts[&0xB000_1001], "Deux\r\n");
    let m = manifest(&crim(&[(4624, 2, 0xB000_1000), (7, 0, 0xFFFF_FFFF)]));
    assert_eq!(m[GUID][&(4624, 2)], 0xB000_1000);
    assert!(!m[GUID].contains_key(&(7, 0)));
    // Cut anywhere: no panic.
    let t = table(1, &["a", "b"]);
    let c = crim(&[(1, 0, 1)]);
    for n in 0..t.len().max(c.len()) {
        message_table(&t[..n.min(t.len())], &mut HashMap::new());
        let _ = manifest(&c[..n.min(c.len())]);
    }
}

#[test]
fn patterns_are_formatted_like_format_message() {
    let args = vec!["alice".to_string(), "S-1-5-21".to_string()];
    assert_eq!(
        format("Compte :%t%1%nSID :%t%2!s!%n%n100%% fait.%r%n", &args),
        "Compte :\talice\nSID :\tS-1-5-21\n\n100% fait."
    );
    assert_eq!(format("%3 manquant", &args), "%3 manquant");
    assert_eq!(format("avant%0après", &args), "avant");
    assert_eq!(format("fin %", &args), "fin %");
}

#[test]
fn a_manifest_event_is_told_with_its_translation_and_parameters() {
    // The provider's DLL holds its manifest and English texts; its French
    // translation sits in `fr-FR\`; the parameters are in another file.
    let dll = pe_with(&[
        (
            Id::Name("WEVT_TEMPLATE".into()),
            1,
            0,
            crim(&[(4624, 2, 0xB000_1000)]),
        ),
        (
            Id::Num(RT_MESSAGETABLE),
            1,
            0x409,
            table(0xB000_1000, &["An account logged on: %1 (%2)\r\n"]),
        ),
    ]);
    let mui = pe_with(&[(
        Id::Num(RT_MESSAGETABLE),
        1,
        0x40c,
        table(0xB000_1000, &["Un compte s'est connecté : %1 (%2)%n\r\n"]),
    )]);
    let params = pe_with(&[(
        Id::Num(RT_MESSAGETABLE),
        1,
        0x40c,
        table(1833, &["Oui\r\n"]),
    )]);
    let files: HashMap<String, Vec<u8>> = [
        ("/windows/system32/adt.dll", dll),
        ("/windows/system32/fr-fr/adt.dll.mui", mui),
        ("/windows/system32/params.dll", params),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let open = move |p: &str| -> Option<Arc<dyn DataSource>> {
        files
            .get(&p.to_lowercase())
            .map(|b| Arc::new(BytesSource::new(b.clone())) as Arc<dyn DataSource>)
    };
    let mut m = Messages::default();
    m.vars.insert("systemroot".into(), "/Windows".into());
    m.languages = vec!["fr-FR".into(), "en-US".into()];
    m.publishers.insert(
        GUID.into(),
        Publisher {
            message: Some("%SystemRoot%\\system32\\adt.dll".into()),
            resource: Some("%SystemRoot%\\system32\\adt.dll".into()),
            parameter: Some("C:\\Windows\\System32\\params.dll".into()),
        },
    );
    let ev = crate::evtx::Event {
        provider: "Microsoft-Windows-Security-Auditing".into(),
        provider_guid: GUID.to_uppercase(),
        event_id: 4624,
        version: Some(2),
        data: vec![
            ("TargetUserName".into(), "alice".into()),
            ("ElevatedToken".into(), "%%1833".into()),
        ],
        ..Default::default()
    };
    assert_eq!(
        m.evtx(&open, &ev).as_deref(),
        Some("Un compte s'est connecté : alice (Oui)")
    );
    // An event the manifest has under another version only: that one.
    let other = crate::evtx::Event {
        version: Some(1),
        ..ev.clone()
    };
    assert!(m.evtx(&open, &other).is_some());
    // An unknown provider: no text.
    let unknown = crate::evtx::Event {
        provider_guid: "{0}".into(),
        ..ev
    };
    assert_eq!(m.evtx(&open, &unknown), None);
}

#[test]
fn a_classic_event_is_told_by_its_whole_identifier() {
    let dll = pe_with(&[(
        Id::Num(RT_MESSAGETABLE),
        1,
        0x409,
        table(0x4000_1B58, &["Service %1 started.\r\n"]),
    )]);
    let open = move |p: &str| -> Option<Arc<dyn DataSource>> {
        (p.eq_ignore_ascii_case("/Windows/System32/svc.dll"))
            .then(|| Arc::new(BytesSource::new(dll.clone())) as Arc<dyn DataSource>)
    };
    let mut m = Messages::default();
    m.vars.insert("systemroot".into(), "/Windows".into());
    m.sources.insert(
        ("system".into(), "service control manager".into()),
        Source {
            messages: vec!["%SystemRoot%\\System32\\svc.dll".into()],
            ..Default::default()
        },
    );
    let ev = crate::evtx::Event {
        provider: "Service Control Manager".into(),
        channel: "System".into(),
        event_id: 7000,
        qualifiers: Some(0x4000),
        data: vec![(String::new(), "Spooler".into())],
        ..Default::default()
    };
    assert_eq!(
        m.evtx(&open, &ev).as_deref(),
        Some("Service Spooler started.")
    );
    // Registered with a GUID, its file without a manifest (CAPI2...): the
    // same identifier in the publisher's message file.
    m.publishers.insert(
        GUID.into(),
        Publisher {
            message: Some("%SystemRoot%\\System32\\svc.dll".into()),
            ..Default::default()
        },
    );
    let with_guid = crate::evtx::Event {
        provider: "Elsewhere".into(),
        provider_guid: GUID.into(),
        ..ev.clone()
    };
    assert_eq!(
        m.evtx(&open, &with_guid).as_deref(),
        Some("Service Spooler started.")
    );
    assert_eq!(
        m.evt(
            &open,
            "System",
            "Service Control Manager",
            0x4000_1B58,
            &["X".into()]
        )
        .as_deref(),
        Some("Service X started.")
    );
}

/// `FORENSICS_WINDOWS_E01` (+ `FORENSICS_LOGS`: log names, `;`-separated,
/// default Security and System): what share of each log's events get a text,
/// the first texts and the providers left without, with `--nocapture`.
#[test]
#[ignore]
fn real_event_messages() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(path) = std::env::var("FORENSICS_WINDOWS_E01") else {
        return;
    };
    let logs = std::env::var("FORENSICS_LOGS").unwrap_or_else(|_| "Security;System".into());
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
        let open = |p: &str| -> Option<Arc<dyn DataSource>> { fs.open_file(p).ok().map(Arc::from) };
        let t = std::time::Instant::now();
        let m = Messages::load(&open);
        if m.is_empty() {
            continue;
        }
        println!(
            "loaded in {:?}: {} publishers, {} sources, languages {:?}",
            t.elapsed(),
            m.publishers.len(),
            m.sources.len(),
            m.languages
        );
        for log in logs.split(';') {
            let Some(src) = open(&format!("/Windows/System32/winevt/Logs/{log}.evtx")) else {
                println!("{log}: no log");
                continue;
            };
            let evtx = crate::evtx::Evtx::open(src).unwrap();
            let (mut total, mut told) = (0usize, 0usize);
            let mut missing: std::collections::BTreeMap<String, usize> = Default::default();
            let mut shown = 0;
            let t = std::time::Instant::now();
            evtx.records(&mut |r| {
                let ev = r.event();
                total += 1;
                let only = std::env::var("FORENSICS_EVENT_ID")
                    .ok()
                    .and_then(|i| i.parse::<u32>().ok());
                match m.evtx(&open, &ev) {
                    Some(text) => {
                        told += 1;
                        if shown < 3 && only.is_none_or(|i| i == ev.event_id) {
                            shown += 1;
                            println!(
                                "--- {} {}\n{}",
                                ev.event_id,
                                ev.provider,
                                text.chars()
                                    .take(if only.is_some() { 6000 } else { 600 })
                                    .collect::<String>()
                            );
                        }
                    }
                    None => {
                        *missing
                            .entry(format!("{} {}", ev.provider, ev.provider_guid))
                            .or_default() += 1
                    }
                }
                true
            });
            println!(
                "{log}: {told}/{total} told in {:?}; without: {missing:?}",
                t.elapsed()
            );
            // Why: each provider left without a text.
            for k in missing.keys() {
                let g = k.rsplit(' ').next().unwrap_or("").to_lowercase();
                let Some(p) = m.publishers.get(&g) else {
                    println!("  {k}: not registered");
                    continue;
                };
                for f in p.resource.iter().chain(p.message.iter()) {
                    let path = m.path(f);
                    let l = m.load_file(&open, f);
                    let events: Vec<_> = l
                        .manifests
                        .get(&g)
                        .map(|e| e.keys().take(8).copied().collect())
                        .unwrap_or_default();
                    println!(
                        "  {k}: {f} -> {path} (opens: {}), {} texts, manifests {:?}, events {events:?}",
                        open(&path).is_some(),
                        l.texts.len(),
                        l.manifests.keys().take(3).collect::<Vec<_>>()
                    );
                }
            }
        }
    }
}
