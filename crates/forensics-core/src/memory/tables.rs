//! The offsets of the Windows structures a build has, from its own PDB: the table
//! `data/windows-structs.json`, written by `tools/symbol-tables` (a development
//! tool that reads Microsoft's public PDBs) and embedded here. The application
//! fetches nothing: a build that is not in the table is *said* (with the command
//! that adds it), and what does not need a table -- the processes, their command
//! lines, the kernel's modules, learned from the image itself -- still works.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Struct {
    pub size: u64,
    pub fields: HashMap<String, u64>,
}

#[derive(Debug, Deserialize)]
pub struct Build {
    pub pdb: String,
    pub key: String,
    pub arch: String,
    pub structs: HashMap<String, Struct>,
    pub symbols: HashMap<String, u64>,
}

#[derive(Deserialize)]
struct Doc {
    builds: Vec<Build>,
}

fn builds() -> &'static [Build] {
    static B: OnceLock<Vec<Build>> = OnceLock::new();
    B.get_or_init(|| {
        serde_json::from_str::<Doc>(include_str!("../../data/windows-structs.json"))
            .map(|d| d.builds)
            .unwrap_or_default()
    })
}

/// The build whose PDB key (the GUID's digits then the age) is `key`.
pub fn find(key: &str) -> Option<&'static Build> {
    builds().iter().find(|b| b.key.eq_ignore_ascii_case(key))
}

impl Build {
    /// The offset of `field` in `structure`.
    pub fn off(&self, structure: &str, field: &str) -> Option<u64> {
        self.structs.get(structure)?.fields.get(field).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_holds_the_builds_it_was_made_for() {
        // Windows 11 22621 x64 and an ARM64 build: the offsets learned from the
        // images themselves (0x168, 0x100, 0x28, 0x110 from the process number).
        for (key, arch) in [
            ("B50E9A38E2FA57AF0D0AFE3814602A441", "x64"),
            ("C88DB4308AC30EFB39144EB14B6C63301", "arm64"),
        ] {
            let b = find(key).expect("a build of the table");
            assert_eq!(b.arch, arch);
            let pid = b.off("_EPROCESS", "UniqueProcessId").unwrap();
            assert_eq!(b.off("_EPROCESS", "ImageFileName").unwrap() - pid, 0x168);
            assert_eq!(
                b.off("_EPROCESS", "InheritedFromUniqueProcessId").unwrap() - pid,
                0x100
            );
            assert_eq!(b.off("_EPROCESS", "CreateTime").unwrap() - pid, 0x28);
            assert_eq!(b.off("_EPROCESS", "Peb").unwrap() - pid, 0x110);
        }
        assert!(find("0000").is_none());
    }
}
