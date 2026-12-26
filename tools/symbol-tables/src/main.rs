//! `symbol-tables add <pdb name> <key> [--out <file>]`: downloads the public PDB
//! `<name>/<key>` of Microsoft's symbol server (with `curl`, into a cache folder),
//! reads from it the offsets of the structure fields and the addresses of the
//! symbols the memory analyses follow, and merges them into the JSON table the
//! application embeds (`crates/forensics-core/data/windows-structs.json`).
//!
//! `<key>` is what the memory treatment shows in the `memory.symbols` artefact
//! ("PDB key": the GUID's digits then the age in hexadecimal) -- so a build the
//! application says it has no table for is added by pasting that line:
//!
//!   cargo run --release -- add ntkrnlmp.pdb C88DB4308AC30EFB39144EB14B6C63301
//!
//! The application never fetches anything: this is development tooling, run by a
//! person, and what it writes is reviewed and committed like any other file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use pdb::{FallibleIterator, MachineType, SymbolData, TypeData, PDB};
use serde_json::{json, Map, Value};

/// The structures and the fields of each that the analyses read. A field that is
/// not in the PDB is left out of the table (a build that does not have it).
const SPEC: &[(&str, &[&str])] = &[
    (
        "_EPROCESS",
        &[
            "Pcb",
            "UniqueProcessId",
            "ActiveProcessLinks",
            "ImageFileName",
            "CreateTime",
            "ExitTime",
            "InheritedFromUniqueProcessId",
            "Peb",
            "Token",
            "ObjectTable",
            "SectionBaseAddress",
            "SessionProcessLinks",
        ],
    ),
    ("_KPROCESS", &["DirectoryTableBase", "ThreadListHead"]),
    (
        "_ETHREAD",
        &[
            "Cid",
            "CreateTime",
            "ExitTime",
            "StartAddress",
            "Win32StartAddress",
            "ThreadListEntry",
            "Tcb",
        ],
    ),
    ("_KTHREAD", &["State", "Teb", "Process", "Priority", "StackBase", "ThreadListEntry"]),
    ("_CLIENT_ID", &["UniqueProcess", "UniqueThread"]),
    (
        "_TOKEN",
        &[
            "UserAndGroups",
            "UserAndGroupCount",
            "Privileges",
            "SessionId",
            "TokenType",
            "IntegrityLevelIndex",
            "AuthenticationId",
        ],
    ),
    ("_SEP_TOKEN_PRIVILEGES", &["Present", "Enabled", "EnabledByDefault"]),
    ("_SID_AND_ATTRIBUTES", &["Sid", "Attributes"]),
    ("_OBJECT_HEADER", &["TypeIndex", "InfoMask", "Body", "HandleCount", "PointerCount"]),
    ("_OBJECT_TYPE", &["Name", "Index", "TotalNumberOfObjects"]),
    ("_HANDLE_TABLE", &["TableCode", "QuotaProcess", "UniqueProcessId", "HandleCount"]),
    (
        "_DRIVER_OBJECT",
        &["DriverStart", "DriverSize", "DriverName", "DriverInit", "MajorFunction", "DriverExtension"],
    ),
    ("_FILE_OBJECT", &["FileName", "DeviceObject", "CurrentByteOffset", "Flags"]),
    ("_CM_KEY_BODY", &["KeyControlBlock"]),
    ("_CM_KEY_CONTROL_BLOCK", &["ParentKcb", "NameBlock"]),
    ("_CM_NAME_CONTROL_BLOCK", &["Compressed", "NameLength", "Name"]),
    ("_OBJECT_HEADER_NAME_INFO", &["Directory", "Name"]),
    ("_OBJECT_HEADER_CREATOR_INFO", &["CreatorUniqueProcess"]),
    ("_HANDLE_TABLE_ENTRY", &["ObjectPointerBits", "GrantedAccessBits", "LowValue", "HighValue"]),
    ("_EX_CALLBACK_ROUTINE_BLOCK", &["Function", "Context"]),
    ("_KLDR_DATA_TABLE_ENTRY", &["InLoadOrderLinks", "DllBase", "SizeOfImage", "FullDllName", "BaseDllName"]),
];

/// Symbols whose address (relative to the image's base) is kept.
const SYMBOLS: &[&str] = &[
    "PsActiveProcessHead",
    "PsLoadedModuleList",
    "PsInitialSystemProcess",
    "ObHeaderCookie",
    "ObTypeIndexTable",
    "ObpInfoMaskToOffset",
    "KiProcessorBlock",
    "CmpHiveListHead",
    "MmSystemRangeStart",
    "PspCreateProcessNotifyRoutine",
    "PspCreateThreadNotifyRoutine",
    "PspLoadImageNotifyRoutine",
    "KiServiceTable",
    "KiServiceLimit",
];

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> Fallible<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out = PathBuf::from("../../crates/forensics-core/data/windows-structs.json");
    let mut positional = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out = PathBuf::from(it.next().ok_or("--out needs a path")?),
            _ => positional.push(a.clone()),
        }
    }
    match positional.as_slice() {
        [cmd, name, key] if cmd == "add" => add(name, key, &out),
        _ => {
            eprintln!("usage: symbol-tables add <pdb name> <key> [--out <json>]");
            std::process::exit(2);
        }
    }
}

/// Downloads `name`/`key` unless cached; the cache is under the user's cache folder.
fn fetch(name: &str, key: &str) -> Fallible<PathBuf> {
    if !key.chars().all(|c| c.is_ascii_hexdigit()) || name.contains(['/', '\\']) {
        return Err("a PDB name and a key of hexadecimal digits are expected".into());
    }
    let home = std::env::var("HOME")?;
    let path = Path::new(&home).join(".cache/forensics-symbols").join(name).join(key).join(name);
    if path.exists() {
        return Ok(path);
    }
    std::fs::create_dir_all(path.parent().ok_or("path")?)?;
    let url = format!("https://msdl.microsoft.com/download/symbols/{name}/{key}/{name}");
    let status = Command::new("curl")
        .args(["-fsSL", "--max-time", "600", "-o"])
        .arg(&path)
        .arg(&url)
        .status()?;
    if !status.success() {
        let _ = std::fs::remove_file(&path);
        return Err(format!("download of {url} failed").into());
    }
    Ok(path)
}

/// The offset of the member `inner` of the structure of type `at`.
fn nested(
    finder: &pdb::TypeFinder<'_>,
    at: pdb::TypeIndex,
    inner: &str,
) -> Fallible<Option<u64>> {
    let TypeData::Class(c) = finder.find(at)?.parse()? else {
        return Ok(None);
    };
    let Some(list) = c.fields else {
        return Ok(None);
    };
    if let TypeData::FieldList(list) = finder.find(list)?.parse()? {
        for f in list.fields {
            if let TypeData::Member(m) = f {
                if m.name.to_string() == inner {
                    return Ok(Some(m.offset));
                }
            }
        }
    }
    Ok(None)
}

fn add(name: &str, key: &str, out: &Path) -> Fallible<()> {
    let path = fetch(name, key)?;
    let mut pdb = PDB::open(std::fs::File::open(&path)?)?;
    let arch = match pdb.debug_information()?.machine_type()? {
        MachineType::Amd64 => "x64",
        MachineType::Arm64 => "arm64",
        MachineType::X86 => "x86",
        other => return Err(format!("machine type {other} is not read").into()),
    };
    // The structures.
    let mut structs: BTreeMap<String, Value> = BTreeMap::new();
    let types = pdb.type_information()?;
    let mut finder = types.finder();
    let mut iter = types.iter();
    while let Some(t) = iter.next()? {
        finder.update(&iter);
        let Ok(TypeData::Class(c)) = t.parse() else {
            continue;
        };
        let class = c.name.to_string().to_string();
        let Some((_, wanted)) = SPEC.iter().find(|(n, _)| *n == class) else {
            continue;
        };
        if c.properties.forward_reference() || structs.contains_key(&class) {
            continue;
        }
        let mut fields = Map::new();
        // `SYMBOL_TABLES_DUMP=_NAME` lists every member of a structure (to write `SPEC`).
        if std::env::var("SYMBOL_TABLES_DUMP").is_ok_and(|n| n == class) {
            if let Some(list) = c.fields {
                if let Ok(TypeData::FieldList(list)) = finder.find(list)?.parse() {
                    for f in list.fields {
                        if let TypeData::Member(m) = f {
                            eprintln!("  {class} +{:#x} {} (type {:?})", m.offset, m.name, m.field_type);
                        }
                    }
                }
            }
        }
        if let Some(list) = c.fields {
            if let Ok(TypeData::FieldList(list)) = finder.find(list)?.parse() {
                for f in list.fields {
                    if let TypeData::Member(m) = f {
                        let field = m.name.to_string().to_string();
                        if wanted.contains(&field.as_str()) && !fields.contains_key(&field) {
                            fields.insert(field.clone(), json!(m.offset));
                        }
                        // A field of a member that is a structure itself: `Outer.Inner`.
                        for w in wanted.iter().filter(|w| w.starts_with(&format!("{field}."))) {
                            let inner = &w[field.len() + 1..];
                            if let Some(off) = nested(&finder, m.field_type, inner)? {
                                fields.insert((*w).to_string(), json!(m.offset + off));
                            }
                        }
                    }
                }
            }
        }
        structs.insert(class, json!({ "size": c.size, "fields": fields }));
    }
    // The symbols.
    let mut symbols = Map::new();
    let address_map = pdb.address_map()?;
    let table = pdb.global_symbols()?;
    let mut syms = table.iter();
    while let Some(s) = syms.next()? {
        if let Ok(SymbolData::Public(p)) = s.parse() {
            let n = p.name.to_string();
            if SYMBOLS.contains(&n.as_ref()) {
                if let Some(rva) = p.offset.to_rva(&address_map) {
                    symbols.insert(n.to_string(), json!(rva.0));
                }
            }
        }
    }
    if structs.is_empty() && symbols.is_empty() {
        return Err("nothing of what the analyses read is in this PDB".into());
    }
    println!(
        "{name} {key} ({arch}): {} structures, {} fields, {} symbols",
        structs.len(),
        structs.values().map(|v| v["fields"].as_object().map_or(0, Map::len)).sum::<usize>(),
        symbols.len()
    );
    // Merged into the table: an entry of the same PDB and key is replaced.
    let mut doc: Value = std::fs::read_to_string(out)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({ "version": 1, "builds": [] }));
    let builds = doc["builds"].as_array_mut().ok_or("builds")?;
    builds.retain(|b| !(b["pdb"] == name && b["key"].as_str().is_some_and(|k| k.eq_ignore_ascii_case(key))));
    builds.push(json!({
        "pdb": name,
        "key": key.to_uppercase(),
        "arch": arch,
        "structs": structs,
        "symbols": symbols,
    }));
    builds.sort_by_key(|b| (b["pdb"].as_str().unwrap_or("").to_string(), b["key"].as_str().unwrap_or("").to_string()));
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&doc)? + "\n")?;
    Ok(())
}
