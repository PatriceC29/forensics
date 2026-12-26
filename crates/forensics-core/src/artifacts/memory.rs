//! The memory catalogue: what a memory image (a crash dump, a minidump, a LiME
//! acquisition, once added as a source: `filesystem::archive::memdump`) says.
//!
//! A memory image is a volume of a few files, and each is read for what it holds:
//!
//! - `Physical memory.bin` (the whole; what lies after the written part of a dump
//!   whose writing stopped is flagged: stale data, no memory) and a minidump's `Memory/<address>.bin`: the **strings** (URLs,
//!   e-mail and IPv4 addresses, Windows paths, SIDs, secrets), the **symbol
//!   references** (`RSDS`) and the **executables** mapped (`MZ`/`PE`) --
//!   `memory::scan`, which needs nothing of the system and so works on any
//!   image, whole or not;
//! - the text files the dump's description is made of (`Dump header.txt`,
//!   `Modules.txt`, `Threads.txt`, `Handles.txt`, `Memory regions.txt`,
//!   `Unloaded modules.txt`): read back into rows, the threads' instruction
//!   pointers and the regions placed in the modules.
//!
//! A file is told by its name and checked by its content (the first line of a
//! table): a `Handles.txt` of a disk is no business of this catalogue.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{put, put_number, row, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::memory::scan::{self, Class, Wanted};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The physical memory, or what a process's memory range holds.
    Memory,
    /// The dump's description (`Dump header.txt`, `Dump information.txt`).
    Header,
    Modules,
    Unloaded,
    Threads,
    Handles,
    Regions,
}

/// A source this small is searched at once, by this thread.
const SMALL: u64 = 16 << 20;

/// The `zone` of what lies after the written part of an incomplete dump.
const STALE: &str =
    "after the written part: what the disk held before, or memory if the writing went further";

const STRINGS: &[&str] = &[
    "memory.urls",
    "memory.emails",
    "memory.ips",
    "memory.paths",
    "memory.sids",
    "memory.secrets",
    "memory.symbols",
    "memory.executables",
    "memory.onions",
    "memory.media",
    "memory.mft",
];

impl Kind {
    /// The artefacts the file feeds.
    pub fn kinds(self) -> &'static [&'static str] {
        match self {
            Kind::Memory => &[
                "memory.urls",
                "memory.emails",
                "memory.ips",
                "memory.paths",
                "memory.sids",
                "memory.secrets",
                "memory.symbols",
                "memory.executables",
                "memory.onions",
                "memory.media",
                "memory.mft",
                "memory.processes",
                "memory.modules",
                "memory.environment",
                "memory.process_sids",
                "memory.threads",
                "memory.handles",
                "memory.network",
                "memory.callbacks",
                "memory.ssdt",
                // Said when a class kept only part of what it met.
                "memory.system",
            ],
            Kind::Header => &["memory.system"],
            Kind::Modules | Kind::Unloaded => &["memory.modules"],
            Kind::Threads => &["memory.threads"],
            Kind::Handles => &["memory.handles"],
            Kind::Regions => &["memory.regions"],
        }
    }
}

/// Which file of a memory image `path` is, if any.
pub fn identify(path: &str) -> Option<Kind> {
    let lower = path.to_lowercase().replace('\\', "/");
    let mut parts = lower.rsplit('/');
    let name = parts.next().unwrap_or("");
    let parent = parts.next().unwrap_or("");
    Some(match name {
        "physical memory.bin" | "physical memory (written part).bin" => Kind::Memory,
        n if parent == "memory" && n.starts_with("0x") && n.ends_with(".bin") => Kind::Memory,
        "dump header.txt" | "dump information.txt" => Kind::Header,
        "modules.txt" => Kind::Modules,
        "unloaded modules.txt" => Kind::Unloaded,
        "threads.txt" => Kind::Threads,
        "handles.txt" => Kind::Handles,
        "memory regions.txt" => Kind::Regions,
        _ => return None,
    })
}

/// What a long reading is on right now: a key the interface translates and, when
/// the work is a count (the 120th of 488 processes), how far it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Phase {
    pub key: &'static str,
    pub done: u64,
    pub total: u64,
}

pub fn read_parts(
    kind: Kind,
    input: &Input,
    wanted: &HashSet<&str>,
    cancel: &(dyn Fn() -> bool + Sync),
    on_bytes: &mut dyn FnMut(u64),
    status: &mut dyn FnMut(Phase),
) -> Result<Vec<NewArtifact>, String> {
    match kind {
        Kind::Memory => memory(input, wanted, cancel, on_bytes, status),
        Kind::Header => Ok(header(input)),
        Kind::Modules => Ok(modules(input, false)),
        Kind::Unloaded => Ok(modules(input, true)),
        Kind::Threads => Ok(threads(input)),
        Kind::Handles => Ok(handles(input)),
        Kind::Regions => Ok(regions(input)),
    }
}

// --- the bytes ---------------------------------------------------------------------

/// `0x` and sixteen digits: addresses that sort as text.
fn address(a: u64) -> String {
    format!("{a:#018x}")
}

fn memory(
    input: &Input,
    wanted: &HashSet<&str>,
    cancel: &(dyn Fn() -> bool + Sync),
    on_bytes: &mut dyn FnMut(u64),
    status: &mut dyn FnMut(Phase),
) -> Result<Vec<NewArtifact>, String> {
    let name = file_name(input);
    // The whole is read, and what lies after the part that was written -- what the
    // disk held before, when a dump's writing stopped -- is flagged, not dropped:
    // it is in the file, and may be evidence. The written part is a copy of the
    // beginning of the whole.
    if name.eq_ignore_ascii_case("Physical memory (written part).bin")
        && (input.sibling)("Physical memory.bin").is_some()
    {
        return Ok(Vec::new());
    }
    let stale_from = if name.eq_ignore_ascii_case("Physical memory.bin") {
        (input.sibling)("Physical memory (written part).bin").map(|s| s.len())
    } else {
        None
    };
    let zone = |address: u64| {
        stale_from
            .filter(|from| address >= *from)
            .map(|_| STALE.to_string())
    };
    let ask = |k: &str| wanted.contains(k);
    // A minidump's range is named by the virtual address it starts at.
    let base = if input
        .path
        .to_lowercase()
        .replace('\\', "/")
        .contains("/memory/0x")
    {
        hex(name.trim_end_matches(".bin")).unwrap_or(0)
    } else {
        0
    };
    let mut want = Wanted::default();
    for (class, kind) in [
        (Class::Url, "memory.urls"),
        (Class::Email, "memory.emails"),
        (Class::Ip, "memory.ips"),
        (Class::Path, "memory.paths"),
        (Class::Sid, "memory.sids"),
        (Class::Secret, "memory.secrets"),
        (Class::Onion, "memory.onions"),
    ] {
        want.classes[class as usize] = ask(kind);
    }
    want.media = ask("memory.media");
    want.mft = ask("memory.mft");
    want.symbols = ask("memory.symbols");
    want.executables = ask("memory.executables");
    let processes = (ask("memory.processes")
        || ask("memory.modules")
        || ask("memory.environment")
        || ask("memory.process_sids")
        || ask("memory.threads")
        || ask("memory.handles")
        || ask("memory.network")
        || ask("memory.callbacks")
        || ask("memory.ssdt"))
        && base == 0;
    if !STRINGS.iter().any(|k| ask(k)) && !processes {
        return Ok(Vec::new());
    }
    let want_strings = STRINGS.iter().any(|k| ask(k));
    // The bar of the file is shared by the passes over its bytes: the search of the
    // strings and the signatures, the search of the processes.
    let passes = u64::from(want_strings)
        + u64::from(processes)
        + u64::from(ask("memory.network") && base == 0);
    let source = &input.source;
    let found = if !want_strings {
        scan::Findings::default()
    } else {
        status(Phase {
            key: "strings",
            ..Default::default()
        });
        let done = AtomicU64::new(0);
        reporting(source.len() <= SMALL, &done, passes, on_bytes, || {
            scan::scan(source, want, cancel, &|n| {
                done.fetch_add(n, Ordering::Relaxed);
            })
        })?
    };

    let mut rows = Vec::new();
    let common = |a: &mut NewArtifact, address_of: u64, count: u64, wide: Option<bool>| {
        put(a, "address", Some(self::address(base + address_of)));
        put_number(a, "occurrences", Some(count as i64));
        if let Some(wide) = wide {
            put(
                a,
                "encoding",
                Some(if wide { "UTF-16" } else { "ASCII" }.into()),
            );
        }
        put(a, "memory_zone", zone(address_of));
    };
    for (class, kind, column) in [
        (Class::Url, "memory.urls", "url"),
        (Class::Email, "memory.emails", "email"),
        (Class::Ip, "memory.ips", "ip_address"),
        (Class::Path, "memory.paths", "windows_path"),
        (Class::Sid, "memory.sids", "sid"),
        (Class::Onion, "memory.onions", "onion"),
    ] {
        if !ask(kind) {
            continue;
        }
        for hit in found.hits(class) {
            let mut a = row(kind);
            a.title = Some(hit.value.clone());
            put(&mut a, column, Some(hit.value.clone()));
            if class == Class::Onion {
                put(
                    &mut a,
                    "onion_version",
                    Some(match hit.label.as_str() {
                        "v2" => "v2 (16 characters)".to_string(),
                        "v3" => "v3 (56 characters)".to_string(),
                        _ => "incomplete name (not a whole v2 or v3 address)".to_string(),
                    }),
                );
            }
            common(&mut a, hit.address, hit.count, Some(hit.wide));
            rows.push(a);
        }
    }
    if ask("memory.secrets") {
        for hit in found.hits(Class::Secret) {
            let mut a = row("memory.secrets");
            a.title = Some(format!("{}: {}", hit.label, clip(&hit.value, 80)));
            put(&mut a, "secret_kind", Some(hit.label.clone()));
            put(&mut a, "secret", Some(hit.value.clone()));
            put(&mut a, "decoded", Some(clip(&hit.detail, 1000)));
            // What is a password in the clear joins the case's secrets.
            let password = match hit.label.as_str() {
                "Basic" => hit.detail.split_once(':').map(|(_, p)| p.to_string()),
                "password" => hit.value.split_once('=').map(|(_, p)| p.to_string()),
                _ => None,
            };
            put(&mut a, "password", password);
            common(&mut a, hit.address, hit.count, Some(hit.wide));
            rows.push(a);
        }
    }
    if ask("memory.media") {
        for m in &found.media {
            let mut a = row("memory.media");
            a.title = Some(format!("{} {}", m.format, address(base + m.address)));
            put(
                &mut a,
                "media_kind",
                Some(
                    match m.kind {
                        "image" => "Picture",
                        "audio" => "Audio",
                        "video" => "Video",
                        _ => "Document",
                    }
                    .into(),
                ),
            );
            put(&mut a, "format", Some(m.format.into()));
            if m.width > 0 {
                put(
                    &mut a,
                    "dimensions",
                    Some(format!("{} × {}", m.width, m.height)),
                );
            }
            put_number(&mut a, "size", Some(m.size as i64));
            // Where it is in the file read: what a preview or an extraction cuts.
            put_number(&mut a, "file_offset", Some(m.address as i64));
            common(&mut a, m.address, m.count, None);
            rows.push(a);
        }
    }
    if ask("memory.mft") {
        // The folder a record is in, by name: the folder of that number *and*
        // sequence found here (a record used again is another folder); two
        // folders of one reference with other names (two volumes) name none.
        let mut folders: std::collections::HashMap<(u64, u16), Option<&str>> =
            std::collections::HashMap::new();
        for r in found.mft.iter().filter(|r| r.directory) {
            folders
                .entry((r.number, r.sequence))
                .and_modify(|n| {
                    if *n != Some(r.name.as_str()) {
                        *n = None;
                    }
                })
                .or_insert(Some(r.name.as_str()));
        }
        let date = |t: u64| crate::filesystem::archive::filetime_utc(t);
        for r in &found.mft {
            let mut a = row("memory.mft");
            a.title = Some(r.name.clone());
            a.occurred =
                r.si.and_then(|t| date(t[0]))
                    .or_else(|| date(r.name_times[0]));
            put(&mut a, "name", Some(r.name.clone()));
            put(
                &mut a,
                "entry_type",
                Some(if r.directory { "Folder" } else { "File" }.into()),
            );
            put(
                &mut a,
                "state",
                Some(if r.in_use { "in use" } else { "deleted" }.into()),
            );
            put_number(&mut a, "size", Some(r.size as i64));
            put_number(&mut a, "file_record", Some(r.number as i64));
            put_number(&mut a, "file_sequence", Some(i64::from(r.sequence)));
            put_number(&mut a, "parent_record", Some(r.parent as i64));
            put(
                &mut a,
                "parent_folder",
                folders
                    .get(&(r.parent, r.parent_sequence))
                    .copied()
                    .flatten()
                    .map(String::from),
            );
            if let Some(t) = r.si {
                put(&mut a, "si_created", date(t[0]));
                put(&mut a, "si_modified", date(t[1]));
                put(&mut a, "si_accessed", date(t[3]));
            }
            put(&mut a, "fn_created", date(r.name_times[0]));
            common(&mut a, r.address, r.count, None);
            rows.push(a);
        }
    }
    if ask("memory.symbols") {
        for s in &found.symbols {
            let mut a = row("memory.symbols");
            a.title = Some(s.pdb.clone());
            put(&mut a, "pdb", Some(s.pdb.clone()));
            put(&mut a, "pdb_guid", Some(s.guid.clone()));
            put_number(&mut a, "age", Some(i64::from(s.age)));
            put(&mut a, "pdb_key", Some(s.key()));
            common(&mut a, s.address, s.count, None);
            rows.push(a);
        }
    }
    if ask("memory.executables") {
        for e in &found.executables {
            let mut a = row("memory.executables");
            let image = if e.is_driver() {
                "driver"
            } else if e.is_dll() {
                "DLL"
            } else {
                "program"
            };
            a.title = Some(format!("{image} {}", address(base + e.address)));
            put(&mut a, "image_type", Some(image.into()));
            put(&mut a, "machine", Some(e.machine_name().into()));
            put(
                &mut a,
                "linked",
                crate::util::unix_seconds_text(i64::from(e.linked)),
            );
            put_number(&mut a, "image_size", Some(i64::from(e.image_size)));
            put(&mut a, "entry_point", Some(format!("{:#x}", e.entry_point)));
            put(&mut a, "subsystem", Some(subsystem(e.subsystem).into()));
            a.data.insert("sections".into(), e.sections.clone().into());
            common(&mut a, e.address, e.count, None);
            rows.push(a);
        }
    }
    if processes {
        status(Phase {
            key: "processes",
            ..Default::default()
        });
        let seen = AtomicU64::new(0);
        let found = reporting(false, &seen, passes, on_bytes, || {
            crate::memory::processes::find(source, cancel, &|n| {
                seen.fetch_add(n, Ordering::Relaxed);
            })
        })?;
        // The network objects of the kernel: one more pass over the bytes.
        let network = if ask("memory.network") && !found.cancelled {
            status(Phase {
                key: "network",
                ..Default::default()
            });
            let seen = AtomicU64::new(0);
            reporting(false, &seen, passes, on_bytes, || {
                crate::memory::network::scan(source, cancel, &|n| {
                    seen.fetch_add(n, Ordering::Relaxed);
                })
            })?
            .0
        } else {
            Vec::new()
        };
        // Each distinct process once, with how many copies the memory holds
        // (a structure is often left behind in several places).
        let mut distinct: Vec<(crate::memory::processes::Process, u64)> = Vec::new();
        for p in &found.processes {
            match distinct
                .iter_mut()
                .find(|(d, _)| (d.pid, &d.name, &d.created) == (p.pid, &p.name, &p.created))
            {
                Some((d, n)) => {
                    *n += 1;
                    if d.exited.is_none() {
                        d.exited = p.exited.clone();
                    }
                }
                None => distinct.push((p.clone(), 1)),
            }
        }
        // What the kernel and the processes say through virtual memory, when the dump's
        // header gives the way in (the architecture, the root, the module list).
        let analysis = header_values(input)
            .map(|h| {
                user_data(
                    source,
                    &h,
                    &distinct,
                    Wants {
                        handles: ask("memory.handles"),
                        kernel: ask("memory.callbacks") || ask("memory.ssdt"),
                    },
                    &network,
                    cancel,
                    status,
                )
            })
            .unwrap_or_default();
        let infos = &analysis.infos;
        if ask("memory.modules") {
            for m in &analysis.modules {
                rows.push(module_row(m, None));
            }
        }
        // The module an address of the kernel's space is in.
        let in_module = |a: u64| {
            analysis
                .modules
                .iter()
                .find(|m| (m.base..m.base + u64::from(m.size)).contains(&a))
        };
        if ask("memory.callbacks") {
            for c in &analysis.callbacks {
                let m = in_module(c.routine);
                let mut a = row("memory.callbacks");
                let what = m.map_or(address(c.routine), |m| {
                    format!("{}+{:#x}", m.name, c.routine - m.base)
                });
                a.title = Some(format!("{} notify {what}", c.kind));
                put(&mut a, "callback_type", Some(c.kind.into()));
                put_number(&mut a, "slot", Some(i64::from(c.slot)));
                put(&mut a, "routine", Some(address(c.routine)));
                put(&mut a, "module", m.map(|m| m.name.clone()));
                put(&mut a, "module_path", m.map(|m| m.path.clone()));
                put(
                    &mut a,
                    "suspect",
                    m.is_none()
                        .then(|| "routine outside every kernel module".into()),
                );
                rows.push(a);
            }
        }
        if ask("memory.ssdt") {
            // What the kernel's own services point at is the kernel: anything else
            // (another module, no module) is flagged.
            let ntos = analysis.modules.first();
            for s in &analysis.services {
                let m = in_module(s.target);
                let mut a = row("memory.ssdt");
                a.title = Some(format!("service {} {}", s.index, address(s.target)));
                put_number(&mut a, "service_index", Some(i64::from(s.index)));
                put(&mut a, "routine", Some(address(s.target)));
                put(&mut a, "module", m.map(|m| m.name.clone()));
                put(
                    &mut a,
                    "suspect",
                    (m.map(|m| m.base) != ntos.map(|n| n.base))
                        .then(|| "service outside the kernel image".into()),
                );
                rows.push(a);
            }
        }
        if ask("memory.network") {
            for e in &analysis.network {
                let mut a = row("memory.network");
                let remote = e.remote.as_ref().map(|(ip, port)| format!("{ip}:{port}"));
                a.title = Some(format!(
                    "{} {} {}{}{}",
                    e.protocol,
                    if e.state.is_empty() {
                        "endpoint"
                    } else {
                        e.state
                    },
                    e.port,
                    remote
                        .as_ref()
                        .map_or(String::new(), |r| format!(" -> {r}")),
                    match (&e.process, e.pid) {
                        (Some(p), Some(pid)) => format!(" ({p} {pid})"),
                        _ => String::new(),
                    }
                ));
                put(&mut a, "protocol", Some(e.protocol.into()));
                put(
                    &mut a,
                    "connection_state",
                    (!e.state.is_empty()).then(|| e.state.to_string()),
                );
                put(
                    &mut a,
                    "ip_version",
                    e.ip_version.map(|v| format!("IPv{v}")),
                );
                put(&mut a, "local_address", e.local_address.clone());
                put_number(&mut a, "local_port", Some(i64::from(e.port)));
                put(
                    &mut a,
                    "remote_address",
                    e.remote.as_ref().map(|(ip, _)| ip.clone()),
                );
                put_number(
                    &mut a,
                    "remote_port",
                    e.remote.as_ref().map(|(_, port)| i64::from(*port)),
                );
                put(&mut a, "process", e.process.clone());
                put_number(&mut a, "pid", e.pid.map(|p| p as i64));
                put(&mut a, "address", Some(address(e.address)));
                put(&mut a, "memory_zone", zone(e.address));
                put_number(&mut a, "occurrences", Some(e.copies as i64));
                rows.push(a);
            }
            if let Some(note) = &analysis.network_note {
                let mut a = row("memory.system");
                a.title = Some("Network".into());
                put(&mut a, "item", Some("Network".into()));
                put(&mut a, "value", Some(note.clone()));
                rows.push(a);
            }
        }
        if let Some(note) = &analysis.note {
            if ask("memory.system") {
                let mut a = row("memory.system");
                a.title = Some("Kernel symbols".into());
                put(&mut a, "item", Some("Kernel symbols".into()));
                put(&mut a, "value", Some(note.clone()));
                rows.push(a);
            }
        }
        for (i, (p, copies)) in distinct.iter().enumerate() {
            let info = infos.get(i).and_then(Option::as_ref);
            if ask("memory.process_sids") {
                for (n, sid) in analysis.sids.get(i).into_iter().flatten().enumerate() {
                    let mut a = row("memory.process_sids");
                    a.title = Some(format!("{} ({}): {}", p.name, p.pid, sid.text));
                    put_number(&mut a, "pid", Some(p.pid as i64));
                    put(&mut a, "process", Some(p.name.clone()));
                    put(&mut a, "sid", Some(sid.text.clone()));
                    put(
                        &mut a,
                        "sid_name",
                        well_known_sid(&sid.text).map(String::from),
                    );
                    put(
                        &mut a,
                        "sid_role",
                        Some(if n == 0 { "user" } else { "group" }.into()),
                    );
                    put(
                        &mut a,
                        "sid_attributes",
                        Some(format!("{:#x}", sid.attributes)),
                    );
                    rows.push(a);
                }
            }
            if ask("memory.handles") {
                for hd in analysis.handles.get(i).into_iter().flatten() {
                    let mut a = row("memory.handles");
                    a.title = Some(format!(
                        "{} {}",
                        hd.type_name,
                        hd.name.as_deref().unwrap_or("")
                    ));
                    put_number(&mut a, "pid", Some(p.pid as i64));
                    put(&mut a, "process", Some(p.name.clone()));
                    put(&mut a, "handle", Some(format!("{:#x}", hd.value)));
                    put(&mut a, "handle_type", Some(hd.type_name.clone()));
                    put(&mut a, "access", Some(format!("{:#x}", hd.access)));
                    put(&mut a, "object_name", hd.name.clone());
                    rows.push(a);
                }
            }
            if ask("memory.threads") {
                for t in analysis.threads.get(i).into_iter().flatten() {
                    let mut a = row("memory.threads");
                    a.title = Some(format!("{} ({}) thread {}", p.name, p.pid, t.id));
                    a.occurred = t.created.clone();
                    put_number(&mut a, "pid", Some(p.pid as i64));
                    put(&mut a, "process", Some(p.name.clone()));
                    put_number(&mut a, "thread_id", Some(t.id as i64));
                    put(&mut a, "created", t.created.clone());
                    put(&mut a, "exited", t.exited.clone());
                    put(
                        &mut a,
                        "start_address",
                        Some(format!("{:#x}", t.start_address)),
                    );
                    put(
                        &mut a,
                        "win32_start_address",
                        Some(format!("{:#x}", t.win32_start_address)),
                    );
                    let module = info.and_then(|i| {
                        i.modules
                            .iter()
                            .find(|m| {
                                (m.base..m.base + u64::from(m.size))
                                    .contains(&t.win32_start_address)
                            })
                            .map(|m| m.name.clone())
                    });
                    put(&mut a, "module", module);
                    rows.push(a);
                }
            }
            if let Some(info) = info {
                if ask("memory.modules") {
                    for m in &info.modules {
                        rows.push(module_row(m, Some(p)));
                    }
                }
                if ask("memory.environment") {
                    for line in &info.environment {
                        let Some((name, value)) = line.split_once('=') else {
                            continue;
                        };
                        let mut a = row("memory.environment");
                        a.title = Some(format!("{name} ({} {})", p.name, p.pid));
                        put_number(&mut a, "pid", Some(p.pid as i64));
                        put(&mut a, "process", Some(p.name.clone()));
                        put(&mut a, "variable", Some(name.to_string()));
                        put(&mut a, "value", Some(value.to_string()));
                        rows.push(a);
                    }
                }
            }
            if !ask("memory.processes") {
                continue;
            }
            let mut a = row("memory.processes");
            if let Some(info) = info {
                put(&mut a, "command_line", info.command_line.clone());
                put(&mut a, "image_path", info.image_path.clone());
                put(&mut a, "current_directory", info.current_directory.clone());
            }
            a.title = Some(format!("{} ({})", p.name, p.pid));
            a.occurred = p.created.clone();
            put_number(&mut a, "pid", Some(p.pid as i64));
            put(&mut a, "name", Some(p.name.clone()));
            put_number(&mut a, "ppid", p.ppid.map(|v| v as i64));
            // The parent, by name, among the processes found (the latest that
            // existed when the child was created).
            let parent = p.ppid.and_then(|pp| {
                distinct
                    .iter()
                    .filter(|(d, _)| d.pid == pp)
                    .filter(|(d, _)| d.created <= p.created || d.created.is_none())
                    .max_by(|(x, _), (y, _)| x.created.cmp(&y.created))
                    .map(|(d, _)| d.name.clone())
            });
            put(&mut a, "parent", parent);
            put(&mut a, "created", p.created.clone());
            put(&mut a, "exited", p.exited.clone());
            put(&mut a, "address", Some(address(p.address)));
            put(&mut a, "memory_zone", zone(p.address));
            put_number(&mut a, "occurrences", Some(*copies as i64));
            rows.push(a);
        }
        if found.layout.is_none() && !found.cancelled {
            let mut a = row("memory.system");
            a.title = Some("Processes".into());
            put(&mut a, "item", Some("Processes".into()));
            put(
                &mut a,
                "value",
                Some("none found: no known Windows program (svchost.exe, csrss.exe...) with its process structure in this memory (a 32-bit or non-Windows image, or too little of it)".into()),
            );
            rows.push(a);
        }
    }
    if ask("memory.system") {
        let mut say = |item: &str, value: String| {
            let mut a = row("memory.system");
            a.title = Some(item.to_string());
            put(&mut a, "item", Some(item.to_string()));
            put(&mut a, "value", Some(value));
            rows.push(a);
        };
        if found.cancelled {
            say(
                &format!("Search of {}", file_name(input)),
                "stopped before the end: the values below the stop are not all there".into(),
            );
        }
        if found.media_truncated {
            say(
                &format!("Search of {}", file_name(input)),
                format!(
                    "more than {} distinct media: the first are kept",
                    scan::MAX_MEDIA_ROWS
                ),
            );
        }
        for (class, what) in [
            (Class::Url, "URLs"),
            (Class::Email, "e-mail addresses"),
            (Class::Ip, "IP addresses"),
            (Class::Path, "paths"),
            (Class::Sid, "SIDs"),
            (Class::Secret, "secrets"),
            (Class::Onion, "onion names"),
        ] {
            if found.truncated(class) {
                say(
                    &format!("Search of {}", file_name(input)),
                    format!(
                        "more than {} distinct {what}: the most frequent are kept",
                        scan::CAP
                    ),
                );
            }
        }
    }
    Ok(rows)
}

/// What a dump's header says of the way into its virtual memory.
struct Header {
    arch: crate::memory::vm::Arch,
    root: u64,
    modules: Option<u64>,
    /// The kernel's entry point, of a raw image (no module list address then).
    kernel_entry: Option<u64>,
}

/// From the `Dump header.txt` beside the image.
fn header_values(input: &Input) -> Option<Header> {
    let text = String::from_utf8_lossy(
        &(input.sibling)("Dump header.txt")?
            .read_range(0..64 << 10)
            .ok()?,
    )
    .into_owned();
    let value = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix(": ")))
            .map(str::trim)
    };
    let arch = crate::memory::vm::Arch::from_name(value("Architecture")?)?;
    let hex = |v: &str| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok();
    Some(Header {
        arch,
        root: hex(value("Directory table base")?)?,
        modules: value("PsLoadedModuleList").and_then(hex),
        kernel_entry: value("Kernel entry point").and_then(hex),
    })
}

use crate::memory::kernel::{Module, UserInfo};

/// What the virtual memory gave.
#[derive(Default)]
struct Analysis {
    /// The `PEB` of each distinct process (`None` where its pages are not in the image).
    infos: Vec<Option<UserInfo>>,
    modules: Vec<Module>,
    /// The SIDs of each process's token and its threads, when the kernel's build is
    /// in the tables.
    sids: Vec<Vec<crate::memory::kernel::Sid>>,
    threads: Vec<Vec<crate::memory::kernel::Thread>>,
    handles: Vec<Vec<crate::memory::kernel::Handle>>,
    /// Said in `memory.system`: why the tables could not be used.
    note: Option<String>,
    /// The network endpoints, and why there are none when the build is not known.
    network: Vec<crate::memory::network::Endpoint>,
    network_note: Option<String>,
    callbacks: Vec<crate::memory::kernel::Callback>,
    services: Vec<crate::memory::kernel::Service>,
}

/// What the virtual memory is asked for beyond the processes.
#[derive(Clone, Copy)]
struct Wants {
    handles: bool,
    /// The kernel's callbacks and service table.
    kernel: bool,
}

fn user_data(
    source: &std::sync::Arc<dyn crate::datasource::DataSource>,
    h: &Header,
    distinct: &[(crate::memory::processes::Process, u64)],
    want: Wants,
    candidates: &[crate::memory::network::Candidate],
    cancel: &(dyn Fn() -> bool + Sync),
    status: &mut dyn FnMut(Phase),
) -> Analysis {
    use crate::memory::{kernel, tables, vm::Space};
    let mut kernel_space = Space::new(source.as_ref(), h.arch, h.root);
    let window = |p: &crate::memory::processes::Process| {
        let from = p.address.checked_sub(kernel::BEFORE as u64)?;
        source
            .read_range(from..p.address + kernel::AFTER as u64)
            .ok()
            .filter(|w| w.len() == kernel::BEFORE + kernel::AFTER)
    };
    let samples: Vec<kernel::Sample> = distinct
        .iter()
        .filter(|(p, _)| p.name.to_ascii_lowercase().ends_with(".exe"))
        .filter_map(|(p, _)| window(p).map(|window| kernel::Sample { window }))
        .take(80)
        .collect();
    status(Phase {
        key: "layout",
        ..Default::default()
    });
    let layout = kernel::learn_layout(&mut kernel_space, source.len(), &samples);
    let word = |w: &[u8], at: usize| {
        w.get(at..at + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
    };
    // The root that maps the kernel: the header's, or -- an image with none (a raw
    // one) -- the System process's (the processor start block's does not map it all).
    let kernel_root = match (h.modules, layout) {
        (None, Some(layout)) => distinct
            .iter()
            .find(|(p, _)| p.pid == 4)
            .and_then(|(p, _)| window(p))
            .and_then(|w| word(&w, kernel::BEFORE - layout.root_before))
            .unwrap_or(h.root),
        _ => h.root,
    };
    let mut system = kernel_space.with_root(kernel_root);
    status(Phase {
        key: "modules",
        ..Default::default()
    });
    // The kernel's modules: from the header's list, or from the kernel's entry point.
    let head = h.modules.or_else(|| {
        h.kernel_entry
            .and_then(|entry| kernel::find_module_list(source, &mut system, entry, cancel))
    });
    let modules = head
        .map(|head| kernel::modules(&mut system, head))
        .unwrap_or_default();
    let mut out = Analysis {
        modules,
        ..Default::default()
    };
    let Some(layout) = layout else {
        return out;
    };
    for (n, (p, _)) in distinct.iter().enumerate() {
        status(Phase {
            key: "userland",
            done: n as u64,
            total: distinct.len() as u64,
        });
        out.infos.push((|| {
            let w = window(p)?;
            let root = word(&w, kernel::BEFORE - layout.root_before)?;
            let peb = word(&w, kernel::BEFORE + layout.peb_after)?;
            if peb == 0 || peb >> 47 != 0 {
                return None;
            }
            kernel::user_info(&mut kernel_space.with_root(root), peb)
        })());
    }
    // What needs the offsets of the build: the kernel's own PDB says which.
    let Some(ntos) = out.modules.first().map(|m| m.base) else {
        return out;
    };
    let Some((pdb, key)) = kernel::codeview(&mut system, ntos) else {
        return out;
    };
    let Some(build) = tables::find(&key) else {
        if !candidates.is_empty() {
            out.network_note = Some(format!(
                "build {pdb} {key} is not in the tables: the owner of a network object is found with them"
            ));
        }
        out.note = Some(format!(
            "build {pdb} {key} is not in the tables: the threads and the tokens of the processes need them (cargo run --release -- add {pdb} {key}, in tools/symbol-tables)"
        ));
        return out;
    };
    let (Some(pid_at), Some(token_at), Some(head_at), Some(table_at)) = (
        build.off("_EPROCESS", "UniqueProcessId"),
        build.off("_EPROCESS", "Token"),
        build.off("_KPROCESS", "ThreadListHead"),
        build.off("_EPROCESS", "ObjectTable"),
    ) else {
        return out;
    };
    if !candidates.is_empty() {
        match crate::memory::network::layout(&key) {
            Some(layout) => {
                // The owner of an object is an EPROCESS: the process whose number sits
                // `pid_at` further, found among the ones the image holds.
                let by_address: std::collections::HashMap<u64, (u64, &str)> = distinct
                    .iter()
                    .map(|(p, _)| (p.address, (p.pid, p.name.as_str())))
                    .collect();
                out.network = crate::memory::network::read(candidates, layout, &mut |owner| {
                    let at = system.translate(owner.checked_add(pid_at)?)?;
                    by_address
                        .get(&at)
                        .map(|(pid, name)| (*pid, (*name).to_string()))
                });
            }
            None => {
                out.network_note = Some(format!(
                    "build {pdb} {key}: the layout of the network objects is known only for {} (the public symbols of tcpip.sys have no types: it is found on a live dump, and a guess would be a wrong port)",
                    crate::memory::network::LAYOUTS
                        .iter()
                        .map(|l| l.what)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
    if want.kernel {
        out.callbacks = kernel::callbacks(&mut system, build, ntos);
        out.services = kernel::service_table(&mut system, build, ntos);
    }
    // A field of the EPROCESS, from the window around the process number.
    let field = |w: &[u8], at: u64| {
        usize::try_from(kernel::BEFORE as i64 + at as i64 - pid_at as i64)
            .ok()
            .and_then(|i| word(w, i))
    };
    for (n, (p, _)) in distinct.iter().enumerate() {
        status(Phase {
            key: if want.handles { "handles" } else { "tokens" },
            done: n as u64,
            total: distinct.len() as u64,
        });
        let w = window(p);
        let sids = w
            .as_deref()
            .and_then(|w| field(w, token_at))
            .map(|t| kernel::token_sids(&mut system, build, t))
            .unwrap_or_default();
        let threads = w
            .as_deref()
            .and_then(|w| field(w, head_at))
            .map(|f| kernel::threads(&mut system, build, f))
            .unwrap_or_default();
        let handles = if want.handles {
            w.as_deref()
                .and_then(|w| field(w, table_at))
                .map(|t| kernel::handles(&mut system, build, ntos, t))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        out.sids.push(sids);
        out.threads.push(threads);
        out.handles.push(handles);
    }
    out
}

/// The name of a well-known SID.
fn well_known_sid(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-2-0" => "Local",
        "S-1-2-1" => "Console logon",
        "S-1-5-4" => "Interactive",
        "S-1-5-6" => "Service",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-18" => "SYSTEM",
        "S-1-5-19" => "LOCAL SERVICE",
        "S-1-5-20" => "NETWORK SERVICE",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-5-113" => "Local account",
        "S-1-16-4096" => "Low integrity",
        "S-1-16-8192" => "Medium integrity",
        "S-1-16-12288" => "High integrity",
        "S-1-16-16384" => "System integrity",
        _ => return None,
    })
}

/// A module of the kernel (`process` none) or of a process.
fn module_row(m: &Module, process: Option<&crate::memory::processes::Process>) -> NewArtifact {
    let mut a = row("memory.modules");
    a.title = Some(m.name.clone());
    put(&mut a, "module", Some(m.path.clone()));
    put(&mut a, "base_address", Some(address(m.base)));
    put_number(&mut a, "size", Some(i64::from(m.size)));
    put(&mut a, "state", Some("loaded".into()));
    match process {
        Some(p) => {
            put(&mut a, "process", Some(format!("{} ({})", p.name, p.pid)));
            put_number(&mut a, "pid", Some(p.pid as i64));
        }
        None => put(&mut a, "process", Some("(kernel)".into())),
    }
    a
}

/// Runs `work` -- which counts the bytes it has read in `done` -- and reports them as
/// they come (`passes` is how many times the file's bytes are read: the bar of the
/// file is shared by them). A small source is read at once, by this thread.
fn reporting<T: Send>(
    inline: bool,
    done: &AtomicU64,
    passes: u64,
    on_bytes: &mut dyn FnMut(u64),
    work: impl FnOnce() -> T + Send,
) -> Result<T, String> {
    let passes = passes.max(1);
    if inline {
        let out = work();
        on_bytes(done.load(Ordering::Relaxed) / passes);
        return Ok(out);
    }
    std::thread::scope(|scope| {
        let worker = scope.spawn(work);
        let mut reported = 0;
        while !worker.is_finished() {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let now = done.load(Ordering::Relaxed);
            on_bytes((now - reported) / passes);
            reported = now;
        }
        let out = worker.join();
        on_bytes((done.load(Ordering::Relaxed) - reported) / passes);
        out
    })
    .map_err(|_| "the search of the memory panicked".to_string())
}

fn subsystem(n: u16) -> &'static str {
    match n {
        1 => "native",
        2 => "GUI",
        3 => "console",
        9 => "Windows CE",
        10..=14 => "EFI",
        16 => "boot application",
        _ => "",
    }
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn file_name<'a>(input: &'a Input) -> &'a str {
    input.path.rsplit(['/', '\\']).next().unwrap_or(input.path)
}

// --- the description ---------------------------------------------------------------

/// The text of a file of the description, within a bound.
fn text_of(input: &Input) -> Option<String> {
    let len = input.source.len();
    if len > 256 << 20 {
        return None;
    }
    let bytes = input.source.read_range(0..len).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// A tab-separated table whose first line is `header`: its rows, else nothing
/// (the file is not the dump's).
fn table(text: &str, header: &str) -> Vec<Vec<String>> {
    let mut lines = text.lines();
    if lines.next() != Some(header) {
        return Vec::new();
    }
    lines
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

fn cell(row: &[String], i: usize) -> Option<String> {
    row.get(i).filter(|c| !c.is_empty()).cloned()
}

fn hex(value: &str) -> Option<u64> {
    u64::from_str_radix(value.trim().trim_start_matches("0x"), 16).ok()
}

/// "Windows minidump", then `Label: value` lines.
fn header(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let mut lines = text.lines();
    let Some(format) = lines
        .next()
        .filter(|f| f.contains("dump") || f.contains("LiME"))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut add = |item: &str, value: &str| {
        let mut a = row("memory.system");
        a.title = Some(item.to_string());
        put(&mut a, "item", Some(item.to_string()));
        put(&mut a, "value", Some(value.to_string()));
        out.push(a);
    };
    add("Format", format);
    for line in lines {
        if let Some((k, v)) = line.split_once(": ") {
            add(k, v);
        }
    }
    out
}

/// `Modules.txt` and `Unloaded modules.txt`.
fn modules(input: &Input, unloaded: bool) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    // Loaded: Base Size Linked Version Name PDB "PDB key"; unloaded: Base Size Linked Name.
    let (head, name_at) = if unloaded {
        ("Base\tSize\tLinked\tName", 3)
    } else {
        ("Base\tSize\tLinked\tVersion\tName\tPDB\tPDB key", 4)
    };
    table(&text, head)
        .into_iter()
        .map(|r| {
            let mut a = row("memory.modules");
            let path = cell(&r, name_at).unwrap_or_default();
            a.title = Some(path.rsplit('\\').next().unwrap_or(&path).to_string());
            put(&mut a, "module", Some(path));
            put(&mut a, "base_address", cell(&r, 0));
            put_number(
                &mut a,
                "size",
                cell(&r, 1).and_then(|s| hex(&s)).map(|s| s as i64),
            );
            put(&mut a, "linked", cell(&r, 2));
            if !unloaded {
                put(&mut a, "module_version", cell(&r, 3));
                put(&mut a, "pdb", cell(&r, 5));
                put(&mut a, "pdb_key", cell(&r, 6));
            }
            put(
                &mut a,
                "state",
                Some(if unloaded { "unloaded" } else { "loaded" }.into()),
            );
            a
        })
        .collect()
}

/// The loaded modules of the dump, read from the `Modules.txt` beside the file:
/// (base, end, name).
fn loaded_modules(input: &Input) -> Vec<(u64, u64, String)> {
    let Some(source) = (input.sibling)("Modules.txt") else {
        return Vec::new();
    };
    let len = source.len().min(64 << 20);
    let Ok(bytes) = source.read_range(0..len) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out: Vec<(u64, u64, String)> =
        table(&text, "Base\tSize\tLinked\tVersion\tName\tPDB\tPDB key")
            .into_iter()
            .filter_map(|r| {
                let base = hex(&cell(&r, 0)?)?;
                let size = hex(&cell(&r, 1)?)?;
                let name = cell(&r, 4)?;
                let name = name.rsplit('\\').next().unwrap_or(&name).to_string();
                Some((base, base.saturating_add(size), name))
            })
            .collect();
    out.sort();
    out
}

fn module_of(modules: &[(u64, u64, String)], address: u64) -> Option<&str> {
    let i = modules.partition_point(|m| m.0 <= address);
    modules[..i]
        .last()
        .filter(|m| address < m.1)
        .map(|m| m.2.as_str())
}

fn threads(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let modules = loaded_modules(input);
    table(
        &text,
        "Id\tCreated\tStart address\tInstruction\tStack pointer\tSuspend\tPriority class\tPriority\tTEB\tStack\tStack size",
    )
    .into_iter()
    .map(|r| {
        let mut a = row("memory.threads");
        let id = cell(&r, 0).and_then(|s| s.parse::<i64>().ok());
        a.title = id.map(|i| format!("thread {i}"));
        a.occurred = cell(&r, 1);
        put_number(&mut a, "thread_id", id);
        put(&mut a, "created", cell(&r, 1));
        put(&mut a, "start_address", cell(&r, 2));
        put(&mut a, "instruction", cell(&r, 3));
        put(&mut a, "stack_pointer", cell(&r, 4));
        put_number(&mut a, "suspend_count", cell(&r, 5).and_then(|s| s.parse().ok()));
        put_number(&mut a, "priority", cell(&r, 7).and_then(|s| s.parse().ok()));
        put(&mut a, "teb", cell(&r, 8));
        put(&mut a, "stack_base", cell(&r, 9));
        put_number(
            &mut a,
            "stack_size",
            cell(&r, 10).and_then(|s| hex(&s)).map(|s| s as i64),
        );
        if let Some(ip) = cell(&r, 3).and_then(|s| hex(&s)) {
            match module_of(&modules, ip) {
                Some(m) => put(&mut a, "module", Some(m.to_string())),
                // Running code that no module explains: injected, or generated
                // (a JIT). Only said when the modules are known.
                None if !modules.is_empty() && ip != 0 => {
                    put(&mut a, "suspect", Some("instruction outside every module".into()))
                }
                None => {}
            }
        }
        a
    })
    .collect()
}

fn handles(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    table(&text, "Handle\tType\tAccess\tName")
        .into_iter()
        .map(|r| {
            let mut a = row("memory.handles");
            let name = cell(&r, 3).unwrap_or_default();
            a.title = Some(format!("{} {}", cell(&r, 1).unwrap_or_default(), name));
            put(&mut a, "handle", cell(&r, 0));
            put(&mut a, "handle_type", cell(&r, 1));
            put(&mut a, "access", cell(&r, 2));
            put(&mut a, "object_name", Some(name));
            a
        })
        .collect()
}

/// The committed regions of the address space; the private executable ones are
/// flagged (malfind's question: where did this code come from?).
fn regions(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = text_of(input) else {
        return Vec::new();
    };
    let modules = loaded_modules(input);
    table(
        &text,
        "Base\tSize\tState\tType\tProtection\tExecutable private",
    )
    .into_iter()
    .filter(|r| r.get(2).map(String::as_str) == Some("commit"))
    .map(|r| {
        let mut a = row("memory.regions");
        let base = cell(&r, 0);
        a.title = base.clone();
        put(&mut a, "base_address", base.clone());
        put_number(
            &mut a,
            "size",
            cell(&r, 1).and_then(|s| hex(&s)).map(|s| s as i64),
        );
        put(&mut a, "state", cell(&r, 2));
        put(&mut a, "region_type", cell(&r, 3));
        put(&mut a, "protection", cell(&r, 4));
        if let Some(m) = base
            .and_then(|b| hex(&b))
            .and_then(|b| module_of(&modules, b))
        {
            put(&mut a, "module", Some(m.to_string()));
        }
        if cell(&r, 5).is_some() {
            put(&mut a, "suspect", Some("private executable memory".into()));
        }
        a
    })
    .collect()
}

#[cfg(test)]
mod tests;
