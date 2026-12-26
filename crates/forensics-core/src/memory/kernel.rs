//! What the kernel's and the processes' own structures say, followed through
//! virtual memory ([`super::vm`]) **without the symbols**: only layouts that do not
//! change between Windows builds are read --
//!
//! - the kernel's loaded modules: `PsLoadedModuleList` (its address is in the
//!   dump's header) is a list of `KLDR_DATA_TABLE_ENTRY`, whose base, size and
//!   names sit at the same places from Windows Vista to 11;
//! - a process's `PEB`: its parameters (the command line, the image path, the
//!   current folder, the environment) and its loader list (the DLLs);
//!
//! and the two offsets of `EPROCESS` that do change, the root of the page tables
//! (`KPROCESS.DirectoryTableBase`) and the pointer to the `PEB`, are **learned from
//! the image**: the first is the field before the process number that is a
//! page-aligned address inside the image followed by a list head, the second the
//! field after it that holds a user address whose page, once translated, looks
//! like a `PEB`. Both are checked on several processes before being believed.

use std::collections::HashSet;

use super::vm::Space;

/// A module of the kernel.
#[derive(Debug, Clone, PartialEq)]
pub struct Module {
    pub base: u64,
    pub size: u32,
    pub name: String,
    pub path: String,
}

/// Modules a list gives at most.
const MAX_MODULES: usize = 4096;
/// Bytes of the environment block read at most.
const MAX_ENV: usize = 256 << 10;

/// The entries of a `LIST_ENTRY` list of `LDR_DATA_TABLE_ENTRY` (the kernel's and
/// the user-mode loader's share the places of what is read), from `head`.
fn loader_list(space: &mut Space, head: u64) -> Vec<Module> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Some(mut cur) = space.u64_at(head) else {
        return out;
    };
    while cur != head && out.len() < MAX_MODULES && seen.insert(cur) {
        let Some(e) = space.read_exact(cur, 0x68) else {
            break;
        };
        let u64_at = |o: usize| u64::from_le_bytes(e[o..o + 8].try_into().unwrap_or([0; 8]));
        let base = u64_at(0x30);
        let size = u32::from_le_bytes(e[0x40..0x44].try_into().unwrap_or([0; 4]));
        if let (Some(path), Some(name)) = (
            space.unicode_string(cur + 0x48),
            space.unicode_string(cur + 0x58),
        ) {
            if base != 0 {
                out.push(Module {
                    base,
                    size,
                    name,
                    path,
                });
            }
        }
        cur = u64_at(0);
    }
    out
}

/// The kernel's modules, from the `PsLoadedModuleList` of the dump's header.
pub fn modules(kernel: &mut Space, list_head: u64) -> Vec<Module> {
    loader_list(kernel, list_head)
}

/// The head of the kernel's module list (`PsLoadedModuleList`) in an image that has no
/// header to say where it is (a raw one): from the kernel's entry point the image's
/// base is found (the first page below with a PE header that holds the entry), then
/// the image's own data is searched for a list head -- two kernel pointers whose
/// `Flink` leads to an entry whose `DllBase` is the kernel's base: the first entry of
/// the list is ntoskrnl's own. Checked by following the list from there.
pub fn find_module_list(
    source: &std::sync::Arc<dyn crate::datasource::DataSource>,
    kernel: &mut Space,
    entry: u64,
    cancel: &(dyn Fn() -> bool + Sync),
) -> Option<u64> {
    find_in_image(kernel, entry).or_else(|| find_by_scan(source, kernel, cancel))
}

fn find_in_image(kernel: &mut Space, entry: u64) -> Option<u64> {
    // The image's base: a page below the entry that starts a PE image holding it.
    let start = entry & !0xfff;
    let (base, size) = (0..16384u64).find_map(|k| {
        let va = start.checked_sub(k * 4096)?;
        let b = kernel.read_exact(va, 0x200)?;
        let pe = usize::try_from(u32::from_le_bytes(b.get(0x3c..0x40)?.try_into().ok()?)).ok()?;
        if b.get(..2)? != b"MZ" || pe > 0x1c0 || b.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let size = u64::from(u32::from_le_bytes(
            b.get(pe + 24 + 56..pe + 24 + 60)?.try_into().ok()?,
        ));
        (va + size > entry).then_some((va, size.min(64 << 20)))
    })?;
    for page in 0..size.div_ceil(4096) {
        let va = base + page * 4096;
        let Some(data) = kernel.read_exact(va, 4096) else {
            continue;
        };
        for (i, w) in data.chunks_exact(16).enumerate() {
            let flink = u64::from_le_bytes(w[..8].try_into().unwrap_or([0; 8]));
            let blink = u64::from_le_bytes(w[8..].try_into().unwrap_or([0; 8]));
            if flink >> 47 != 0x1ffff || blink >> 47 != 0x1ffff || flink & 7 != 0 {
                continue;
            }
            // The first entry is the kernel's: its `DllBase` is the base.
            if kernel.u64_at(flink + 0x30) != Some(base) {
                continue;
            }
            let head = va + (i * 16) as u64;
            let list = modules(kernel, head);
            if list.len() >= 8 && list.first().is_some_and(|m| m.base == base) {
                return Some(head);
            }
        }
    }
    None
}

/// The head of the list when the kernel's own header cannot be found (some builds
/// leave no usable header page): the memory is searched for the first entry of the
/// list -- ntoskrnl's: `Flink`, `Blink` and `DllBase` kernel pointers, then at 0x58
/// the `UNICODE_STRING` `BaseDllName` of 24 bytes whose text is `nt...exe` -- and the
/// head is that entry's `Blink`. Checked by following the list from there.
fn find_by_scan(
    source: &std::sync::Arc<dyn crate::datasource::DataSource>,
    kernel: &mut Space,
    cancel: &(dyn Fn() -> bool + Sync),
) -> Option<u64> {
    let (hits, _) = super::processes::for_each_chunk(source, cancel, &|_| {}, &|buf, end, _| {
        let mut out = Vec::new();
        let mut q = 0x58usize;
        while q < end && q + 16 <= buf.len() {
            // A UNICODE_STRING of 24 bytes (maximum 24 to 64) with a kernel pointer.
            if buf[q] == 24 && buf[q + 1] == 0 && (24..=64).contains(&buf[q + 2]) && buf[q + 3] == 0
            {
                let w = |o: usize| {
                    u64::from_le_bytes(
                        buf[q - 0x58 + o..q - 0x58 + o + 8]
                            .try_into()
                            .unwrap_or([0; 8]),
                    )
                };
                let ptr = u64::from_le_bytes(buf[q + 8..q + 16].try_into().unwrap_or([0; 8]));
                if [w(0), w(8), w(0x30), ptr]
                    .iter()
                    .all(|v| v >> 47 == 0x1ffff)
                    && w(0x30) & 0xfff == 0
                {
                    out.push((w(8), w(0x30), ptr));
                }
            }
            q += 8;
        }
        out
    });
    for (blink, base, ptr) in hits.into_iter().flatten() {
        let Some(name) = kernel.read_exact(ptr, 24) else {
            continue;
        };
        let units: Vec<u16> = name
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let name = String::from_utf16_lossy(&units).to_ascii_lowercase();
        if !(name.starts_with("nt") && name.ends_with(".exe")) {
            continue;
        }
        let list = modules(kernel, blink);
        if list.len() >= 8 && list.first().is_some_and(|m| m.base == base) {
            return Some(blink);
        }
    }
    None
}

/// What a process's `PEB` gives.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UserInfo {
    pub command_line: Option<String>,
    pub image_path: Option<String>,
    pub current_directory: Option<String>,
    pub environment: Vec<String>,
    pub modules: Vec<Module>,
}

/// The `PEB` at `peb` of the address space `process`: its parameters and its DLLs.
pub fn user_info(process: &mut Space, peb: u64) -> Option<UserInfo> {
    let b = process.read_exact(peb, 0x28)?;
    let (ldr, params) = (
        u64::from_le_bytes(b[0x18..0x20].try_into().ok()?),
        u64::from_le_bytes(b[0x20..0x28].try_into().ok()?),
    );
    let mut info = UserInfo::default();
    if params != 0 {
        info.image_path = process.unicode_string(params + 0x60);
        info.command_line = process.unicode_string(params + 0x70);
        info.current_directory = process.unicode_string(params + 0x38);
        if let (Some(env), Some(size)) = (
            process.u64_at(params + 0x80),
            process.u64_at(params + 0x3f0),
        ) {
            if env != 0 && size > 0 {
                let size = (size as usize).min(MAX_ENV);
                if let Some(block) = process.read(env, size) {
                    let units: Vec<u16> = block
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    info.environment = units
                        .split(|u| *u == 0)
                        .take_while(|s| !s.is_empty())
                        .map(String::from_utf16_lossy)
                        .take(2048)
                        .collect();
                }
            }
        }
    }
    if ldr != 0 {
        // `PEB_LDR_DATA.InLoadOrderModuleList` is at 0x10.
        info.modules = loader_list(process, ldr + 0x10);
    }
    (info.command_line.is_some() || info.image_path.is_some() || !info.modules.is_empty())
        .then_some(info)
}

/// The PDB a loaded PE image says it was built from (its debug directory's CodeView
/// record): the PDB's name and its key (the GUID's digits then the age), which finds
/// the build in [`super::tables`].
pub fn codeview(space: &mut Space, base: u64) -> Option<(String, String)> {
    let head = space.read_exact(base, 0x400)?;
    let pe = usize::try_from(u32::from_le_bytes(head.get(0x3c..0x40)?.try_into().ok()?)).ok()?;
    if head.get(..2)? != b"MZ" || head.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    // The debug directory: entry 6 of the data directories (PE32+: at 0x70 of the
    // optional header, which starts 24 bytes into the NT headers).
    let dir = pe + 24 + 0x70 + 6 * 8;
    let rva = u64::from(u32::from_le_bytes(head.get(dir..dir + 4)?.try_into().ok()?));
    let size = u32::from_le_bytes(head.get(dir + 4..dir + 8)?.try_into().ok()?) as usize;
    let entries = space.read_exact(base + rva, size.min(28 * 16))?;
    for e in entries.chunks_exact(28) {
        // Type 2 is CodeView; its data is at `AddressOfRawData`.
        if u32::from_le_bytes(e[12..16].try_into().ok()?) != 2 {
            continue;
        }
        let len = u32::from_le_bytes(e[16..20].try_into().ok()?) as usize;
        let at = u64::from(u32::from_le_bytes(e[20..24].try_into().ok()?));
        let cv = space.read_exact(base + at, len.clamp(24, 512))?;
        if cv.get(..4)? != b"RSDS" {
            continue;
        }
        let guid = format!(
            "{:08X}{:04X}{:04X}{}",
            u32::from_le_bytes(cv[4..8].try_into().ok()?),
            u16::from_le_bytes(cv[8..10].try_into().ok()?),
            u16::from_le_bytes(cv[10..12].try_into().ok()?),
            cv[12..20]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>(),
        );
        let age = u32::from_le_bytes(cv[20..24].try_into().ok()?);
        let name = cv.get(24..)?.split(|b| *b == 0).next()?;
        let name = String::from_utf8_lossy(name);
        return Some((
            name.rsplit(['\\', '/']).next().unwrap_or(&name).to_string(),
            format!("{guid}{age:X}"),
        ));
    }
    None
}

/// A thread of a process.
#[derive(Debug, Clone, PartialEq)]
pub struct Thread {
    pub id: u64,
    pub created: Option<String>,
    pub exited: Option<String>,
    pub start_address: u64,
    pub win32_start_address: u64,
}

/// A security identifier of a process's token.
#[derive(Debug, Clone, PartialEq)]
pub struct Sid {
    pub text: String,
    pub attributes: u32,
}

/// A `SID` as text: `S-1-5-21-...`.
pub fn sid_text(b: &[u8]) -> Option<String> {
    let (revision, count) = (*b.first()?, usize::from(*b.get(1)?));
    if revision != 1 || count > 15 {
        return None;
    }
    let authority = b
        .get(2..8)?
        .iter()
        .fold(0u64, |a, x| (a << 8) | u64::from(*x));
    let mut out = format!("S-1-{authority}");
    for i in 0..count {
        let at = 8 + i * 4;
        out.push_str(&format!(
            "-{}",
            u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?)
        ));
    }
    Some(out)
}

/// The SIDs of a token (`EX_FAST_REF` value `fast_ref`): the user first, then the
/// groups.
pub fn token_sids(kernel: &mut Space, build: &super::tables::Build, fast_ref: u64) -> Vec<Sid> {
    let mut out = Vec::new();
    let token = fast_ref & !0xf;
    let (Some(count_at), Some(groups_at)) = (
        build.off("_TOKEN", "UserAndGroupCount"),
        build.off("_TOKEN", "UserAndGroups"),
    ) else {
        return out;
    };
    if token >> 47 != 0x1ffff {
        return out;
    }
    let (Some(count), Some(groups)) = (
        kernel
            .read_exact(token + count_at, 4)
            .and_then(|b| b.try_into().ok().map(u32::from_le_bytes)),
        kernel.u64_at(token + groups_at),
    ) else {
        return out;
    };
    for i in 0..u64::from(count.min(128)) {
        let Some(entry) = kernel.read_exact(groups + i * 16, 16) else {
            break;
        };
        let sid = u64::from_le_bytes(entry[..8].try_into().unwrap_or([0; 8]));
        let attributes = u32::from_le_bytes(entry[8..12].try_into().unwrap_or([0; 4]));
        if let Some(text) = kernel.read(sid, 8 + 15 * 4).and_then(|b| sid_text(&b)) {
            out.push(Sid { text, attributes });
        }
    }
    out
}

/// An open handle of a process.
#[derive(Debug, Clone, PartialEq)]
pub struct Handle {
    pub value: u64,
    pub type_name: String,
    pub name: Option<String>,
    pub access: u32,
}

/// Handles one table gives at most.
const MAX_HANDLES: usize = 1 << 16;

/// Where the pieces of an object's name are.
struct ObjectLayout {
    masks: u64,
    info_mask_at: u64,
    body_at: u64,
    name_at: u64,
    dir_at: u64,
}

/// The registry key an object of type `Key` is: its `CM_KEY_BODY` leads to the key
/// control block, whose name block holds the key's own name (ASCII when
/// `Compressed`, else UTF-16) and whose `ParentKcb` leads up to the root.
fn key_path(kernel: &mut Space, build: &super::tables::Build, body: u64) -> Option<String> {
    let kcb_at = build.off("_CM_KEY_BODY", "KeyControlBlock")?;
    let parent_at = build.off("_CM_KEY_CONTROL_BLOCK", "ParentKcb")?;
    let block_at = build.off("_CM_KEY_CONTROL_BLOCK", "NameBlock")?;
    let compressed_at = build.off("_CM_NAME_CONTROL_BLOCK", "Compressed")?;
    let length_at = build.off("_CM_NAME_CONTROL_BLOCK", "NameLength")?;
    let name_at = build.off("_CM_NAME_CONTROL_BLOCK", "Name")?;
    let mut parts: Vec<String> = Vec::new();
    let mut kcb = kernel.u64_at(body + kcb_at)?;
    for _ in 0..64 {
        if kcb >> 47 != 0x1ffff {
            break;
        }
        let block = kernel.u64_at(kcb + block_at)?;
        let compressed = kernel.read_exact(block + compressed_at, 1)?[0] != 0;
        let len = usize::from(u16::from_le_bytes(
            kernel.read_exact(block + length_at, 2)?.try_into().ok()?,
        ));
        if len == 0 || len > 1024 {
            break;
        }
        let raw = kernel.read_exact(block + name_at, len)?;
        parts.push(if compressed {
            raw.iter().map(|b| char::from(*b)).collect()
        } else {
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        });
        kcb = kernel.u64_at(kcb + parent_at)?;
    }
    // A hive's root key is named like the key it is mounted as: said once. The
    // names are in upper case, as the registry keeps them to compare them.
    parts.reverse();
    parts.dedup_by(|b, a| a.eq_ignore_ascii_case(b));
    (!parts.is_empty()).then(|| {
        let mut path = String::new();
        for p in &parts {
            if !path.ends_with('\\') {
                path.push('\\');
            }
            path.push_str(p.trim_start_matches('\\'));
        }
        path
    })
}

/// The full name of an object (`\BaseNamedObjects\Name`): its own, then the one of
/// each object directory above it, up to the root (a directory with no name).
fn object_path(kernel: &mut Space, header: u64, info_mask: u8, l: ObjectLayout) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let (mut header, mut mask) = (header, info_mask);
    for _ in 0..16 {
        if mask & 2 == 0 {
            break;
        }
        let offset = kernel.read_exact(l.masks + u64::from(mask & 3), 1)?[0];
        let info = header.checked_sub(u64::from(offset))?;
        let Some(name) = kernel.unicode_string(info + l.name_at) else {
            break;
        };
        parts.push(name);
        let dir = kernel.u64_at(info + l.dir_at)?;
        if dir == 0 {
            break;
        }
        // The directory is an object too: its header is before its body.
        header = dir.checked_sub(l.body_at)?;
        mask = kernel.read_exact(header + l.info_mask_at, 1)?[0];
    }
    (!parts.is_empty()).then(|| {
        format!(
            "\\{}",
            parts.into_iter().rev().collect::<Vec<_>>().join("\\")
        )
    })
}

/// The handles of a process: `table` is its `EPROCESS.ObjectTable`, `ntos` the
/// kernel's base. The table is a tree of pages (`TableCode`: its low bits say how
/// deep): pages of 16-byte entries at the bottom, pages of pointers above. An
/// entry holds, from bit 20, the object header's address (4 bits shifted: it is
/// 16-aligned); the object's type is its header's `TypeIndex` undone with
/// `ObHeaderCookie` and the header's own address, in `ObTypeIndexTable`; its name
/// is the `FileName` of a file object, else the name header before the object
/// header (`ObpInfoMaskToOffset` says where).
pub fn handles(
    kernel: &mut Space,
    build: &super::tables::Build,
    ntos: u64,
    table: u64,
) -> Vec<Handle> {
    let mut out = Vec::new();
    let (Some(table_code_at), Some(type_name_at), Some(file_name_at)) = (
        build.off("_HANDLE_TABLE", "TableCode"),
        build.off("_OBJECT_TYPE", "Name"),
        build.off("_FILE_OBJECT", "FileName"),
    ) else {
        return out;
    };
    let (Some(type_index_at), Some(info_mask_at), Some(body_at), Some(name_at), Some(dir_at)) = (
        build.off("_OBJECT_HEADER", "TypeIndex"),
        build.off("_OBJECT_HEADER", "InfoMask"),
        build.off("_OBJECT_HEADER", "Body"),
        build.off("_OBJECT_HEADER_NAME_INFO", "Name"),
        build.off("_OBJECT_HEADER_NAME_INFO", "Directory"),
    ) else {
        return out;
    };
    let (Some(cookie_rva), Some(types_rva), Some(masks_rva)) = (
        build.symbols.get("ObHeaderCookie"),
        build.symbols.get("ObTypeIndexTable"),
        build.symbols.get("ObpInfoMaskToOffset"),
    ) else {
        return out;
    };
    let Some(cookie) = kernel.read_exact(ntos + cookie_rva, 1).map(|b| b[0]) else {
        return out;
    };
    if table >> 47 != 0x1ffff {
        return out;
    }
    let Some(code) = kernel.u64_at(table + table_code_at) else {
        return out;
    };
    let (level, base) = (code & 7, code & !7);
    // The pages of entries, with the index of their first entry.
    let mut pages: Vec<(u64, u64)> = Vec::new();
    match level {
        0 => pages.push((base, 0)),
        1 => {
            if let Some(top) = kernel.read_exact(base, 4096) {
                for (j, p) in top.chunks_exact(8).enumerate() {
                    let p = u64::from_le_bytes(p.try_into().unwrap_or([0; 8]));
                    if p != 0 {
                        pages.push((p, j as u64 * 256));
                    }
                }
            }
        }
        2 => {
            if let Some(top) = kernel.read_exact(base, 4096) {
                for (i, p) in top.chunks_exact(8).enumerate() {
                    let mid = u64::from_le_bytes(p.try_into().unwrap_or([0; 8]));
                    let Some(mid) = (mid != 0).then(|| kernel.read_exact(mid, 4096)).flatten()
                    else {
                        continue;
                    };
                    for (j, p) in mid.chunks_exact(8).enumerate() {
                        let p = u64::from_le_bytes(p.try_into().unwrap_or([0; 8]));
                        if p != 0 {
                            pages.push((p, (i as u64 * 512 + j as u64) * 256));
                        }
                    }
                }
            }
        }
        _ => return out,
    }
    for (page, first) in pages {
        let Some(entries) = kernel.read_exact(page, 4096) else {
            continue;
        };
        for (n, e) in entries.chunks_exact(16).enumerate() {
            let index = first + n as u64;
            if index == 0 || out.len() >= MAX_HANDLES {
                continue;
            }
            let low = u64::from_le_bytes(e[..8].try_into().unwrap_or([0; 8]));
            let high = u64::from_le_bytes(e[8..].try_into().unwrap_or([0; 8]));
            if low >> 20 == 0 {
                continue;
            }
            let header = ((low >> 20) << 4) | 0xffff_0000_0000_0000;
            let Some(h) = kernel.read_exact(header, (body_at as usize).max(0x30)) else {
                continue;
            };
            let type_index = h[type_index_at as usize] ^ cookie ^ ((header >> 8) & 0xff) as u8;
            let info_mask = h[info_mask_at as usize];
            let Some(type_ptr) = kernel.u64_at(ntos + types_rva + u64::from(type_index) * 8) else {
                continue;
            };
            let Some(type_name) = kernel.unicode_string(type_ptr + type_name_at) else {
                continue;
            };
            let name = if type_name == "Key" {
                key_path(kernel, build, header + body_at)
            } else if type_name == "File" {
                kernel.unicode_string(header + body_at + file_name_at)
            } else if info_mask & 2 != 0 {
                object_path(
                    kernel,
                    header,
                    info_mask,
                    ObjectLayout {
                        masks: ntos + masks_rva,
                        info_mask_at,
                        body_at,
                        name_at,
                        dir_at,
                    },
                )
            } else {
                None
            };
            out.push(Handle {
                value: index * 4,
                type_name,
                name,
                access: (high & 0x01ff_ffff) as u32,
            });
        }
    }
    out
}

/// The threads of a process, from the `Flink` of its `ThreadListHead`: each entry is
/// the `ThreadListEntry` of an `ETHREAD`, the last leads back to the head, whose
/// address is the process's (a thread's `Tcb.Process`) plus the head's offset.
pub fn threads(kernel: &mut Space, build: &super::tables::Build, head_flink: u64) -> Vec<Thread> {
    let mut out = Vec::new();
    let off = |s: &str, f: &str| build.off(s, f);
    let (
        Some(entry_at),
        Some(cid_at),
        Some(create_at),
        Some(exit_at),
        Some(start_at),
        Some(win32_at),
    ) = (
        // The list of `KPROCESS.ThreadListHead` links the `KTHREAD`s (the first member
        // of the `ETHREAD`): its entry is the one of `_KTHREAD`.
        off("_KTHREAD", "ThreadListEntry"),
        off("_ETHREAD", "Cid"),
        off("_ETHREAD", "CreateTime"),
        off("_ETHREAD", "ExitTime"),
        off("_ETHREAD", "StartAddress"),
        off("_ETHREAD", "Win32StartAddress"),
    )
    else {
        return out;
    };
    let (Some(kproc_at), Some(head_at), Some(tcb_at)) = (
        off("_KTHREAD", "Process"),
        off("_KPROCESS", "ThreadListHead"),
        off("_ETHREAD", "Tcb"),
    ) else {
        return out;
    };
    let mut head = None;
    let mut cur = head_flink;
    let mut seen = HashSet::new();
    while out.len() < 8192 && seen.insert(cur) && cur >> 47 == 0x1ffff {
        if head == Some(cur) {
            break;
        }
        let Some(eth) = cur.checked_sub(entry_at) else {
            break;
        };
        let (
            Some(id),
            Some(process),
            Some(created),
            Some(exited),
            Some(start),
            Some(win32),
            Some(next),
        ) = (
            kernel.u64_at(eth + cid_at + 8),
            kernel.u64_at(eth + tcb_at + kproc_at),
            kernel.u64_at(eth + create_at),
            kernel.u64_at(eth + exit_at),
            kernel.u64_at(eth + start_at),
            kernel.u64_at(eth + win32_at),
            kernel.u64_at(cur),
        )
        else {
            break;
        };
        head = head.or(Some(process + head_at));
        if head == Some(cur) {
            break;
        }
        out.push(Thread {
            id,
            created: super::filetime(created)
                .filter(|_| (127_000_000_000_000_000..143_000_000_000_000_000).contains(&created)),
            exited: super::filetime(exited)
                .filter(|_| (127_000_000_000_000_000..143_000_000_000_000_000).contains(&exited)),
            start_address: start,
            win32_start_address: win32,
        });
        cur = next;
    }
    out
}

/// A routine the kernel calls on an event: a driver's, registered by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    /// `process` (creation and exit), `thread`, `image` (a module being mapped).
    pub kind: &'static str,
    pub slot: u32,
    pub routine: u64,
}

/// The notify routines of the kernel (`PspCreateProcessNotifyRoutine`,
/// `PspCreateThreadNotifyRoutine`, `PspLoadImageNotifyRoutine`: 64 `EX_CALLBACK`s
/// each -- a pointer to a block whose low four bits are a count -- the block's
/// `Function` at +8). `ntos` is the kernel's base.
pub fn callbacks(kernel: &mut Space, build: &super::tables::Build, ntos: u64) -> Vec<Callback> {
    let mut out = Vec::new();
    for (kind, symbol) in [
        ("process", "PspCreateProcessNotifyRoutine"),
        ("thread", "PspCreateThreadNotifyRoutine"),
        ("image", "PspLoadImageNotifyRoutine"),
    ] {
        let Some(rva) = build.symbols.get(symbol) else {
            continue;
        };
        let Some(array) = kernel.read_exact(ntos + rva, 64 * 8) else {
            continue;
        };
        for (slot, w) in array.chunks_exact(8).enumerate() {
            let fast_ref = u64::from_le_bytes(w.try_into().unwrap_or([0; 8]));
            let block = fast_ref & !0xf;
            if fast_ref >> 47 != 0x1ffff || block == 0 {
                continue;
            }
            if let Some(routine) = kernel.u64_at(block + 8) {
                if routine >> 47 == 0x1ffff {
                    out.push(Callback {
                        kind,
                        slot: slot as u32,
                        routine,
                    });
                }
            }
        }
    }
    out
}

/// A system service of the kernel's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub index: u32,
    pub target: u64,
}

/// The kernel's system service table (`KiServiceTable`, `KiServiceLimit` entries of
/// 32 bits: the target's offset from the table, shifted left by four, the low bits
/// being the stack arguments' count). A target outside the kernel is what a hook
/// looks like.
pub fn service_table(kernel: &mut Space, build: &super::tables::Build, ntos: u64) -> Vec<Service> {
    let (Some(table), Some(limit)) = (
        build.symbols.get("KiServiceTable"),
        build.symbols.get("KiServiceLimit"),
    ) else {
        return Vec::new();
    };
    let table = ntos + table;
    // The limit is a number of services, a few hundred: a wild one is no table.
    let Some(limit) = kernel
        .u64_at(ntos + limit)
        .filter(|n| (1..=4096).contains(n))
    else {
        return Vec::new();
    };
    let Some(bytes) = kernel.read_exact(table, limit as usize * 4) else {
        return Vec::new();
    };
    bytes
        .chunks_exact(4)
        .enumerate()
        .map(|(index, w)| {
            let off = i32::from_le_bytes([w[0], w[1], w[2], w[3]]);
            Service {
                index: index as u32,
                target: table.wrapping_add_signed(i64::from(off >> 4)),
            }
        })
        .collect()
}

/// Where `EPROCESS` keeps what the user-mode analysis needs, from its process
/// number field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserLayout {
    /// `KPROCESS.DirectoryTableBase`, before the process number.
    pub root_before: usize,
    /// The `PEB` pointer, after it.
    pub peb_after: usize,
}

/// A process to learn from: where its number field is and the bytes around it
/// (`BEFORE` before, `AFTER` after).
pub struct Sample {
    pub window: Vec<u8>,
}

pub const BEFORE: usize = 0x800;
pub const AFTER: usize = 0x400;

fn word(w: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(w.get(at..at + 8)?.try_into().ok()?))
}

/// The two offsets, learned from `samples` (windows around the process number of
/// processes the image shows), each checked on several of them.
pub fn learn_layout(kernel: &mut Space, memory_len: u64, samples: &[Sample]) -> Option<UserLayout> {
    if samples.len() < 5 {
        return None;
    }
    // The root of the page tables: the field before the process number that is, for
    // most processes, the page of a table of the image -- and a different one for
    // each (a counter of the same shape repeats its values).
    let mut best: Option<(usize, usize)> = None;
    for before in (0x40..=BEFORE - 0x20).step_by(8) {
        let mut roots = HashSet::new();
        let mut votes = 0;
        for s in samples {
            let Some(root) = word(&s.window, BEFORE - before) else {
                continue;
            };
            let root = root & 0x0000_ffff_ffff_f000;
            if root != 0 && root < memory_len && kernel.is_root(root) {
                votes += 1;
                roots.insert(root);
            }
        }
        if roots.len() * 10 < votes * 8 {
            continue;
        }
        if best.is_none_or(|(_, v)| votes > v) {
            best = Some((before, votes));
        }
    }
    let (root_before, votes) = best?;
    if votes * 10 < samples.len() * 7 {
        return None;
    }
    // The PEB: the field after the number that, translated through the process's
    // own root, is the start of a block whose second and third pointers (`Ldr`,
    // `ProcessParameters`) are user addresses.
    let mut best: Option<(usize, usize)> = None;
    for after in (8..AFTER - 8).step_by(8) {
        let mut votes = 0;
        for s in samples {
            let (Some(root), Some(peb)) = (
                word(&s.window, BEFORE - root_before),
                word(&s.window, BEFORE + after),
            ) else {
                continue;
            };
            if peb == 0 || peb >> 47 != 0 || peb & 0xfff != 0 {
                continue;
            }
            let mut space = kernel.with_root(root);
            if let Some(b) = space.read_exact(peb, 0x28) {
                let user = |at: usize| {
                    let v = u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]));
                    v != 0 && v >> 47 == 0
                };
                if user(0x10) && user(0x18) && user(0x20) {
                    votes += 1;
                }
            }
        }
        if best.is_none_or(|(_, v)| votes > v) {
            best = Some((after, votes));
        }
    }
    let (peb_after, votes) = best?;
    // Processes without user pages (the kernel's own, the ones paged out) do not
    // vote: a third of the samples is enough.
    if votes < 3 || votes * 10 < samples.len() * 3 {
        return None;
    }
    Some(UserLayout {
        root_before,
        peb_after,
    })
}

#[cfg(test)]
mod tests {
    use super::super::vm::{tests::mapped, Arch, Space};
    use super::*;
    use crate::datasource::memory::BytesSource;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A UNICODE_STRING at `at` pointing at `data_at` of the page `page` of `m`.
    fn ustr(m: &mut [u8], page: usize, at: usize, data_at: usize, text: &str, va_base: u64) {
        let bytes = utf16(text);
        m[page * 4096 + data_at..page * 4096 + data_at + bytes.len()].copy_from_slice(&bytes);
        let o = page * 4096 + at;
        m[o..o + 2].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        m[o + 2..o + 4].copy_from_slice(&(bytes.len() as u16 + 2).to_le_bytes());
        m[o + 8..o + 16].copy_from_slice(&(va_base + data_at as u64).to_le_bytes());
    }

    #[test]
    fn a_peb_gives_the_command_line_the_environment_and_the_dlls() {
        // One page holds everything, mapped at `va` (page 9), tables in pages 1-4.
        let va = 0x0000_0001_0000_0000u64;
        let mut m = mapped(Arch::X64, va, 9, 16);
        let base = 9;
        let put64 = |m: &mut Vec<u8>, at: usize, v: u64| {
            m[base * 4096 + at..base * 4096 + at + 8].copy_from_slice(&v.to_le_bytes());
        };
        // PEB at +0: Ldr +0x100, parameters +0x200.
        put64(&mut m, 0x18, va + 0x100);
        put64(&mut m, 0x20, va + 0x200);
        // Parameters: image path, command line, current folder, environment.
        ustr(&mut m, base, 0x200 + 0x60, 0x800, "C:\\Windows\\a.exe", va);
        ustr(
            &mut m,
            base,
            0x200 + 0x70,
            0x840,
            "a.exe --flag \"x y\"",
            va,
        );
        ustr(&mut m, base, 0x200 + 0x38, 0x8a0, "C:\\Work\\", va);
        let env = utf16("PATH=C:\\bin\0USER=ann\0");
        m[base * 4096 + 0x900..base * 4096 + 0x900 + env.len()].copy_from_slice(&env);
        put64(&mut m, 0x200 + 0x80, va + 0x900);
        put64(&mut m, 0x200 + 0x3f0, env.len() as u64 + 4);
        // Loader list: head at Ldr+0x10 -> entry (+0x300) -> head.
        put64(&mut m, 0x100 + 0x10, va + 0x300);
        put64(&mut m, 0x300, va + 0x100 + 0x10);
        put64(&mut m, 0x300 + 0x30, 0x7ff6_0000_0000);
        m[base * 4096 + 0x340..base * 4096 + 0x344].copy_from_slice(&0x5000u32.to_le_bytes());
        ustr(
            &mut m,
            base,
            0x300 + 0x48,
            0xa00,
            "C:\\Windows\\System32\\kernel32.dll",
            va,
        );
        ustr(&mut m, base, 0x300 + 0x58, 0xa80, "kernel32.dll", va);
        let src = BytesSource::new(m);
        let mut space = Space::new(&src, Arch::X64, 4096);
        let info = user_info(&mut space, va).expect("a PEB");
        assert_eq!(info.image_path.as_deref(), Some("C:\\Windows\\a.exe"));
        assert_eq!(info.command_line.as_deref(), Some("a.exe --flag \"x y\""));
        assert_eq!(info.current_directory.as_deref(), Some("C:\\Work\\"));
        assert_eq!(info.environment, vec!["PATH=C:\\bin", "USER=ann"]);
        assert_eq!(info.modules.len(), 1);
        assert_eq!(info.modules[0].name, "kernel32.dll");
        assert_eq!(
            (info.modules[0].base, info.modules[0].size),
            (0x7ff6_0000_0000, 0x5000)
        );
    }

    #[test]
    fn a_sid_is_written_as_text_and_a_damaged_one_is_refused() {
        // S-1-5-21-1-2-3-1001
        let mut b = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for v in [21u32, 1, 2, 3, 1001] {
            b.extend(v.to_le_bytes());
        }
        assert_eq!(sid_text(&b).as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(
            sid_text(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).as_deref(),
            Some("S-1-5-18")
        );
        assert!(sid_text(&[2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).is_none());
        assert!(sid_text(&[1, 15, 0, 0, 0, 0, 0, 5, 1]).is_none());
    }

    #[test]
    fn tokens_threads_and_debug_directories_in_garbage_never_panic() {
        let build = super::super::tables::find("B50E9A38E2FA57AF0D0AFE3814602A441").unwrap();
        for fill in [0x00u8, 0xff, 0x41] {
            for arch in [Arch::X64, Arch::Arm64] {
                let src = BytesSource::new(vec![fill; 64 * 4096]);
                let mut space = Space::new(&src, arch, 4096);
                for va in [0u64, 0x1000, 0xffff_f800_0000_0000, 0xffff_9000_0000_0000] {
                    let _ = codeview(&mut space, va);
                    let _ = token_sids(&mut space, build, va);
                    let _ = threads(&mut space, build, va);
                    let _ = handles(&mut space, build, va, va);
                }
            }
        }
    }

    #[test]
    fn garbage_behind_the_pointers_never_panics() {
        for fill in [0x00u8, 0xff, 0x41, 0x7f] {
            for arch in [Arch::X64, Arch::Arm64] {
                let src = BytesSource::new(vec![fill; 64 * 4096]);
                let mut space = Space::new(&src, arch, 4096);
                for va in [0u64, 0x1000, 0x7ff6_0000_0000, 0xffff_f800_0000_0000] {
                    let _ = user_info(&mut space, va);
                    let _ = modules(&mut space, va);
                }
                let samples: Vec<Sample> = (0..6)
                    .map(|_| Sample {
                        window: vec![fill; BEFORE + AFTER],
                    })
                    .collect();
                let _ = learn_layout(&mut space, 64 * 4096, &samples);
            }
        }
    }

    #[test]
    fn a_module_list_is_followed_and_a_cycle_does_not_loop() {
        let va = 0xffff_f800_0000_0000u64;
        let mut m = mapped(Arch::Arm64, va, 9, 16);
        let base = 9;
        let put64 = |m: &mut Vec<u8>, at: usize, v: u64| {
            m[base * 4096 + at..base * 4096 + at + 8].copy_from_slice(&v.to_le_bytes());
        };
        // head (+0) -> A (+0x100) -> B (+0x300) -> A (a cycle that skips the head).
        put64(&mut m, 0, va + 0x100);
        put64(&mut m, 0x100, va + 0x300);
        put64(&mut m, 0x300, va + 0x100);
        for (at, name, b) in [
            (0x100usize, "ntoskrnl.exe", 0xffff_f800_1000_0000u64),
            (0x300, "tcpip.sys", 0xffff_f800_2000_0000),
        ] {
            put64(&mut m, at + 0x30, b);
            ustr(
                &mut m,
                base,
                at + 0x48,
                0x800 + at,
                &format!("\\SystemRoot\\{name}"),
                va,
            );
            ustr(&mut m, base, at + 0x58, 0xc00 + at, name, va);
        }
        let src = BytesSource::new(m);
        let mut kernel = Space::new(&src, Arch::Arm64, 4096);
        let list = modules(&mut kernel, va);
        assert_eq!(
            list.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
            vec!["ntoskrnl.exe", "tcpip.sys"]
        );
    }
}
