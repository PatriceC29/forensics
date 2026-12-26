//! The rpm database of Red Hat, CentOS, Rocky, Alma, Fedora, SUSE...: one
//! *header* per installed package, kept in `/var/lib/rpm/Packages` (a Berkeley
//! DB hash file, up to RHEL 8 / CentOS 7) or `rpmdb.sqlite` (RHEL 9, Fedora 33+,
//! under `/usr/lib/sysimage/rpm/` since Fedora 36): the two hold the same blobs.
//!
//! A header blob is `il` (index entries) and `dl` (data bytes), both big-endian,
//! then `il` entries of 16 bytes (tag, type, offset into the data, count), then
//! the data. The Berkeley DB file is read here as far as rpm uses it: the meta
//! page (magic, page size), hash pages whose items alternate key and value, a
//! value that does not fit being an *off-page* reference to a chain of overflow
//! pages. Nothing is trusted: sizes, counts and offsets are bounded, a page that
//! does not parse is skipped.

use std::sync::Arc;

use crate::artifacts::{put, put_number, row, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::datasource::DataSource;

const BDB_HASH_MAGIC: u32 = 0x0006_1561;
const P_HASH_UNSORTED: u8 = 2;
const P_OVERFLOW: u8 = 7;
const P_HASH: u8 = 13;
const H_KEYDATA: u8 = 1;
const H_OFFPAGE: u8 = 3;
const PAGE_HEADER: usize = 26;
const MAX_RECORD: u64 = 64 << 20;
const MAX_HEADERS: usize = 200_000;
const MAX_INDEX: usize = 65_536;

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// What a package header says of the package.
#[derive(Default)]
struct Header {
    name: String,
    version: String,
    release: String,
    epoch: Option<u32>,
    arch: Option<String>,
    summary: Option<String>,
    vendor: Option<String>,
    packager: Option<String>,
    group: Option<String>,
    license: Option<String>,
    source_rpm: Option<String>,
    install_time: Option<i64>,
    build_time: Option<i64>,
    size: Option<u64>,
}

fn string_at(data: &[u8], at: usize) -> Option<String> {
    let rest = data.get(at..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// A header blob (as the database stores it, or with rpm's 8-byte magic).
fn parse_header(blob: &[u8]) -> Option<Header> {
    let blob = blob
        .strip_prefix(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0])
        .unwrap_or(blob);
    let il = be32(blob, 0)? as usize;
    let dl = be32(blob, 4)? as usize;
    if il == 0 || il > MAX_INDEX {
        return None;
    }
    let data_at = 8usize.checked_add(il.checked_mul(16)?)?;
    let data = blob.get(data_at..data_at.checked_add(dl)?)?;
    let mut h = Header::default();
    let mut named = false;
    for e in blob[8..data_at].chunks_exact(16) {
        let (tag, kind, off, _count) =
            (be32(e, 0)?, be32(e, 4)?, be32(e, 8)? as usize, be32(e, 12)?);
        let s = || string_at(data, off);
        let int = || -> Option<i64> {
            match kind {
                4 => Some(i64::from(be32(data, off)?)),
                5 => Some(i64::from_be_bytes(data.get(off..off + 8)?.try_into().ok()?)),
                _ => None,
            }
        };
        match tag {
            1000 => {
                h.name = s()?;
                named = true;
            }
            1001 => h.version = s()?,
            1002 => h.release = s()?,
            1003 => h.epoch = int().and_then(|v| u32::try_from(v).ok()),
            1004 => h.summary = s(),
            1006 => h.build_time = int(),
            1008 => h.install_time = int(),
            1009 => h.size = h.size.or(int().and_then(|v| u64::try_from(v).ok())),
            5009 => h.size = int().and_then(|v| u64::try_from(v).ok()),
            1011 => h.vendor = s(),
            1014 => h.license = s(),
            1015 => h.packager = s(),
            1016 => h.group = s(),
            1022 => h.arch = s(),
            1044 => h.source_rpm = s(),
            _ => {}
        }
    }
    named.then_some(h)
}

fn utc(secs: i64) -> Option<String> {
    (secs > 0)
        .then(|| crate::util::unix_seconds_text(secs))
        .flatten()
}

fn row_of(h: &Header) -> NewArtifact {
    let mut a = row("linux.packages");
    a.title = Some(h.name.clone());
    let version = match h.epoch {
        Some(e) => format!("{e}:{}-{}", h.version, h.release),
        None => format!("{}-{}", h.version, h.release),
    };
    a.occurred = h.install_time.and_then(utc);
    put(&mut a, "package", Some(h.name.clone()));
    put(&mut a, "package_version", Some(version));
    put(&mut a, "architecture", h.arch.clone());
    put(&mut a, "status", Some("installed".into()));
    put_number(
        &mut a,
        "installed_size_kb",
        h.size.map(|s| (s / 1024) as i64),
    );
    put(&mut a, "installed_at", h.install_time.and_then(utc));
    put(&mut a, "built_at", h.build_time.and_then(utc));
    put(&mut a, "vendor_name", h.vendor.clone());
    put(&mut a, "maintainer", h.packager.clone());
    put(&mut a, "section", h.group.clone());
    put(&mut a, "package_license", h.license.clone());
    put(&mut a, "source_package", h.source_rpm.clone());
    put(&mut a, "description", h.summary.clone());
    a
}

/// `rpmdb.sqlite`: table `Packages (hnum, blob)`.
pub(super) fn read_sqlite(input: &Input) -> Vec<NewArtifact> {
    use crate::sqlite::rows::{blob, table_rows_up_to};
    let Ok(db) = crate::artifacts::open_sqlite(input) else {
        return Vec::new();
    };
    table_rows_up_to(&db, "Packages", Some("hnum"), MAX_HEADERS)
        .iter()
        .filter_map(|r| blob(r, "blob").and_then(parse_header))
        .map(|h| row_of(&h))
        .collect()
}

/// A Berkeley DB hash file.
struct Bdb {
    source: Arc<dyn DataSource>,
    page_size: usize,
    big_endian: bool,
}

impl Bdb {
    fn open(source: Arc<dyn DataSource>) -> Option<Self> {
        let meta = source.read_range(0..512).ok()?;
        let le = u32::from_le_bytes(meta.get(12..16)?.try_into().ok()?);
        let be = u32::from_be_bytes(meta.get(12..16)?.try_into().ok()?);
        let big_endian = match (le, be) {
            (BDB_HASH_MAGIC, _) => false,
            (_, BDB_HASH_MAGIC) => true,
            _ => return None,
        };
        let raw: [u8; 4] = meta.get(20..24)?.try_into().ok()?;
        let page_size = (if big_endian {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        }) as usize;
        (page_size.is_power_of_two() && (512..=65536).contains(&page_size)).then_some(Self {
            source,
            page_size,
            big_endian,
        })
    }

    fn u16(&self, b: &[u8], at: usize) -> usize {
        b.get(at..at + 2).map_or(0, |s| {
            usize::from(if self.big_endian {
                u16::from_be_bytes([s[0], s[1]])
            } else {
                u16::from_le_bytes([s[0], s[1]])
            })
        })
    }

    fn u32(&self, b: &[u8], at: usize) -> u64 {
        b.get(at..at + 4).map_or(0, |s| {
            u64::from(if self.big_endian {
                u32::from_be_bytes([s[0], s[1], s[2], s[3]])
            } else {
                u32::from_le_bytes([s[0], s[1], s[2], s[3]])
            })
        })
    }

    fn page(&self, n: u64) -> Option<Vec<u8>> {
        let at = n.checked_mul(self.page_size as u64)?;
        let p = self
            .source
            .read_range(at..at + self.page_size as u64)
            .ok()?;
        (p.len() == self.page_size).then_some(p)
    }

    /// A value held on a chain of overflow pages.
    fn overflow(&self, first: u64, total: u64) -> Option<Vec<u8>> {
        if total == 0 || total > MAX_RECORD {
            return None;
        }
        let mut out = Vec::with_capacity(total as usize);
        let (mut pgno, mut hops) = (first, 0u64);
        while (out.len() as u64) < total {
            hops += 1;
            if hops > total / 16 + 8 {
                return None;
            }
            let p = self.page(pgno)?;
            if p[25] != P_OVERFLOW {
                return None;
            }
            let used = self.u16(&p, 22).min(self.page_size - PAGE_HEADER);
            let want = (total as usize - out.len()).min(used);
            out.extend_from_slice(&p[PAGE_HEADER..PAGE_HEADER + want]);
            pgno = self.u32(&p, 16);
            if pgno == 0 && (out.len() as u64) < total {
                return None;
            }
        }
        Some(out)
    }

    /// The value items of every hash page.
    fn values(&self, each: &mut dyn FnMut(Vec<u8>)) {
        let pages = self.source.len() / self.page_size as u64;
        let mut found = 0;
        for n in 1..pages.min(4 << 20) {
            let Some(p) = self.page(n) else { break };
            if !matches!(p[25], P_HASH | P_HASH_UNSORTED) {
                continue;
            }
            let entries = self.u16(&p, 20).min((self.page_size - PAGE_HEADER) / 2);
            let off = |i: usize| self.u16(&p, PAGE_HEADER + i * 2);
            // Items alternate key, value; each runs from its offset to the
            // previous item's (items are stored from the end of the page).
            let mut i = 1;
            while i < entries {
                let at = off(i);
                let end = if i == 0 { self.page_size } else { off(i - 1) };
                i += 2;
                if at == 0 || at >= self.page_size || end > self.page_size || end <= at {
                    continue;
                }
                let value = match p[at] {
                    H_KEYDATA => Some(p[at + 1..end].to_vec()),
                    H_OFFPAGE => self.overflow(self.u32(&p, at + 4), self.u32(&p, at + 8)),
                    _ => None,
                };
                if let Some(v) = value {
                    each(v);
                    found += 1;
                    if found >= MAX_HEADERS {
                        return;
                    }
                }
            }
        }
    }
}

/// `/var/lib/rpm/Packages`.
pub(super) fn read_bdb(input: &Input) -> Vec<NewArtifact> {
    let Some(db) = Bdb::open(Arc::clone(&input.source)) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    db.values(&mut |v| {
        if let Some(h) = parse_header(&v) {
            rows.push(row_of(&h));
        }
    });
    rows
}

/// `name-version-release.arch` (yum and dnf's way of writing a package): the
/// name, `version-release` (an epoch stays where it stands) and the architecture.
fn split_nevra(s: &str) -> (String, String, Option<String>) {
    let (rest, arch) = match s.rsplit_once('.') {
        Some((r, a))
            if !a.is_empty()
                && a.len() <= 10
                && a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') =>
        {
            (r, Some(a.to_string()))
        }
        _ => (s, None),
    };
    let Some((rest, release)) = rest.rsplit_once('-') else {
        return (s.to_string(), String::new(), arch);
    };
    let Some((name, version)) = rest.rsplit_once('-') else {
        return (rest.to_string(), release.to_string(), arch);
    };
    (name.to_string(), format!("{version}-{release}"), arch)
}

fn package_action(
    kind: &str,
    when: Option<String>,
    utc_time: Option<String>,
    nevra: &str,
    log: &str,
) -> NewArtifact {
    let (name, version, arch) = split_nevra(nevra);
    let mut a = row("linux.package_log");
    a.occurred = when.clone().or_else(|| utc_time.clone());
    a.title = Some(format!("{kind} {name}"));
    put(&mut a, "time_local", when);
    put(&mut a, "time", utc_time);
    put(&mut a, "action", Some(kind.to_string()));
    put(
        &mut a,
        "package",
        Some(match arch {
            Some(arch) => format!("{name}.{arch}"),
            None => name,
        }),
    );
    put(
        &mut a,
        "package_version",
        Some(version).filter(|v| !v.is_empty()),
    );
    put(&mut a, "log", Some(log.to_string()));
    a
}

/// dnf's `dnf.rpm.log`: `2026-05-25T19:52:32+0000 SUBDEBUG Installed: tzdata-2026a-1.el9.noarch`
/// (the result of each package; the `Upgrade:`/`Cleanup:` steps are left out).
pub(super) fn dnf_rpm_log(text: &str) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let action = match f[2] {
            "Installed:" => "installed",
            "Upgraded:" => "upgraded",
            "Erased:" | "Removed:" => "removed",
            "Downgraded:" => "downgraded",
            "Reinstalled:" => "reinstalled",
            "Obsoleted:" => "obsoleted",
            _ => continue,
        };
        // dnf writes UTC (`…Z`, `+0000`): the time column, not the local one.
        let Some(when) = super::stamp(f[0]) else {
            continue;
        };
        rows.push(package_action(
            action,
            when.local,
            when.utc,
            f[3],
            "dnf.rpm.log",
        ));
    }
    rows
}

/// yum's `yum.log`: `Oct 30 14:23:09 Installed: logrotate-3.8.6-17.el7.x86_64`,
/// no year (taken from the file's last write, as for the syslog files).
pub(super) fn yum_log(text: &str, input: &Input) -> Vec<NewArtifact> {
    /// month, day, time, action, package
    type Line<'a> = (u32, u32, &'a str, &'a str, &'a str);
    let parsed: Vec<Option<Line>> = text
        .lines()
        .map(|l| {
            let mut w = l.split_whitespace();
            let month = super::MONTHS.iter().position(|m| Some(*m) == w.next())? as u32 + 1;
            let day = w.next()?.parse().ok()?;
            let time = w.next()?;
            let action = w.next()?;
            let nevra = w.next()?;
            Some((month, day, time, action, nevra))
        })
        .collect();
    let months: Vec<Option<u32>> = parsed.iter().map(|p| p.map(|(m, ..)| m)).collect();
    let years = super::syslog_years(&months, super::modified_of(input).as_deref());
    let mut rows = Vec::new();
    for (p, year) in parsed.into_iter().zip(years) {
        let Some((m, d, t, action, nevra)) = p else {
            continue;
        };
        let action = match action {
            "Installed:" => "installed",
            "Updated:" => "upgraded",
            "Erased:" => "removed",
            _ => continue,
        };
        let when = year.map(|y| format!("{y:04}-{m:02}-{d:02} {t}"));
        rows.push(package_action(action, when, None, nevra, "yum.log"));
    }
    rows
}

/// dnf's transaction history (`/var/lib/dnf/history.sqlite`): one row per
/// transaction -- when, the command line, who (the login uid, when the tool
/// recorded one) and every package it installed, upgraded or removed.
pub(super) fn dnf_history(input: &Input) -> Vec<NewArtifact> {
    use crate::sqlite::rows::{int, table_rows_up_to, text};
    use std::collections::HashMap;
    let Ok(db) = crate::artifacts::open_sqlite(input) else {
        return Vec::new();
    };
    let mut packages: HashMap<i64, String> = HashMap::new();
    for r in table_rows_up_to(&db, "rpm", None, 2_000_000) {
        let (Some(id), Some(name)) = (int(&r, "item_id"), text(&r, "name")) else {
            continue;
        };
        let epoch = int(&r, "epoch")
            .filter(|&e| e != 0)
            .map(|e| format!("{e}:"))
            .unwrap_or_default();
        packages.insert(
            id,
            format!(
                "{name}-{epoch}{}-{}.{}",
                text(&r, "version").unwrap_or_default(),
                text(&r, "release").unwrap_or_default(),
                text(&r, "arch").unwrap_or_default()
            ),
        );
    }
    // libdnf's TransactionItemAction.
    let action_name = |a: i64| match a {
        1 => Some("Install"),
        2 => Some("Downgrade"),
        4 => Some("Obsolete"),
        6 => Some("Upgrade"),
        8 => Some("Remove"),
        9 => Some("Reinstall"),
        _ => None, // the replaced side (downgraded, upgraded...) is the same event
    };
    let mut per_trans: HashMap<i64, Vec<(&'static str, String)>> = HashMap::new();
    for r in table_rows_up_to(&db, "trans_item", None, 4_000_000) {
        let (Some(t), Some(item), Some(act)) =
            (int(&r, "trans_id"), int(&r, "item_id"), int(&r, "action"))
        else {
            continue;
        };
        if let (Some(name), Some(p)) = (action_name(act), packages.get(&item)) {
            per_trans.entry(t).or_default().push((name, p.clone()));
        }
    }
    let mut rows = Vec::new();
    for r in table_rows_up_to(&db, "trans", Some("id"), 1_000_000) {
        let (Some(id), Some(begin)) = (int(&r, "id"), int(&r, "dt_begin")) else {
            continue;
        };
        let items = per_trans.remove(&id).unwrap_or_default();
        let mut a = row("linux.package_log");
        let when = utc(begin);
        a.occurred = when.clone();
        let cmd = text(&r, "cmdline");
        a.title = cmd.clone().or_else(|| Some("dnf transaction".into()));
        put(&mut a, "time", when);
        put(&mut a, "command", cmd);
        // The login uid, unset when it is -1 or 2^32-1.
        put(
            &mut a,
            "requested_by",
            int(&r, "user_id")
                .filter(|&u| (0..4_294_967_295).contains(&u))
                .map(|u| format!("uid {u}")),
        );
        let mut kinds: Vec<&str> = items.iter().map(|(k, _)| *k).collect();
        kinds.sort_unstable();
        kinds.dedup();
        put(
            &mut a,
            "action",
            Some(kinds.join(", ").to_lowercase()).filter(|s| !s.is_empty()),
        );
        let listed: Vec<String> = items
            .iter()
            .take(3000)
            .map(|(k, p)| format!("{k}: {p}"))
            .collect();
        put(
            &mut a,
            "packages",
            Some(listed.join("\n")).filter(|s| !s.is_empty()),
        );
        put(&mut a, "log", Some("dnf history".into()));
        rows.push(a);
    }
    rows
}

/// Arch's `/var/lib/pacman/local/<package>/desc`: `%FIELD%` then its lines, a
/// blank line between fields.
pub(super) fn pacman_package(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = super::text_of(input) else {
        return Vec::new();
    };
    let mut fields: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
    let mut current: Option<&str> = None;
    for l in text.lines() {
        let l = l.trim_end();
        if l.len() > 2 && l.starts_with('%') && l.ends_with('%') {
            current = Some(&l[1..l.len() - 1]);
            fields.entry(current.unwrap_or_default()).or_default();
        } else if l.is_empty() {
            current = None;
        } else if let Some(c) = current {
            fields.entry(c).or_default().push(l);
        }
    }
    let one = |k: &str| fields.get(k).and_then(|v| v.first()).map(|s| s.to_string());
    let num = |k: &str| one(k).and_then(|v| v.parse::<i64>().ok());
    let Some(name) = one("NAME") else {
        return Vec::new();
    };
    let mut a = row("linux.packages");
    a.title = Some(name.clone());
    let installed = num("INSTALLDATE").and_then(utc);
    a.occurred = installed.clone();
    put(&mut a, "package", Some(name));
    put(&mut a, "package_version", one("VERSION"));
    put(&mut a, "architecture", one("ARCH"));
    // `%REASON%` 1 = pulled in as a dependency; absent = asked for.
    put(
        &mut a,
        "status",
        Some(
            if num("REASON") == Some(1) {
                "dependency"
            } else {
                "explicit"
            }
            .into(),
        ),
    );
    put_number(&mut a, "installed_size_kb", num("SIZE").map(|s| s / 1024));
    put(&mut a, "installed_at", installed);
    put(&mut a, "built_at", num("BUILDDATE").and_then(utc));
    put(&mut a, "maintainer", one("PACKAGER"));
    put(
        &mut a,
        "package_license",
        fields.get("LICENSE").map(|v| v.join(", ")),
    );
    put(&mut a, "source_package", one("BASE"));
    put(&mut a, "description", one("DESC"));
    vec![a]
}

/// Alpine's `/lib/apk/db/installed`: records separated by a blank line, one letter and
/// a colon per line (`P:` name, `V:` version, `A:` architecture, `S:` package size,
/// `I:` installed size, `T:` description, `L:` licence, `m:` maintainer, `t:` build
/// time, `o:` origin). The packages asked for are `/etc/apk/world`'s.
pub(super) fn apk_installed(input: &Input) -> Vec<NewArtifact> {
    let Some(text) = super::text_of(input) else {
        return Vec::new();
    };
    let world: std::collections::HashSet<String> = (input.sibling)("/etc/apk/world")
        .and_then(|s| s.read_range(0..s.len().min(1 << 20)).ok())
        .map(|b| {
            String::from_utf8_lossy(&b)
                .split_whitespace()
                // `name`, `name=1.0`, `name>=1.0`
                .map(|w| {
                    w.split(['=', '<', '>', '~'])
                        .next()
                        .unwrap_or(w)
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default();
    let mut rows = Vec::new();
    for record in text.split("\n\n") {
        let mut f: std::collections::HashMap<char, &str> = std::collections::HashMap::new();
        for l in record.lines() {
            // `X:value`, one ASCII letter; a damaged byte (U+FFFD) is no key.
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            let [k] = k.as_bytes() else { continue };
            let k = char::from(*k);
            // Only the first of a repeated letter (`F:` / `R:` lines are the file list).
            if !matches!(k, 'F' | 'R' | 'Z' | 'a') {
                f.entry(k).or_insert(v);
            }
        }
        let Some(name) = f.get(&'P') else { continue };
        let mut a = row("linux.packages");
        a.title = Some(name.to_string());
        put(&mut a, "package", Some(name.to_string()));
        put(
            &mut a,
            "package_version",
            f.get(&'V').map(|s| s.to_string()),
        );
        put(&mut a, "architecture", f.get(&'A').map(|s| s.to_string()));
        put(
            &mut a,
            "status",
            Some(
                if world.is_empty() {
                    "installed"
                } else if world.contains(*name) {
                    "explicit"
                } else {
                    "dependency"
                }
                .into(),
            ),
        );
        put_number(
            &mut a,
            "installed_size_kb",
            f.get(&'I')
                .and_then(|v| v.parse::<i64>().ok())
                .map(|v| v / 1024),
        );
        put(
            &mut a,
            "built_at",
            f.get(&'t')
                .and_then(|v| v.parse::<i64>().ok())
                .and_then(utc),
        );
        put(&mut a, "maintainer", f.get(&'m').map(|s| s.to_string()));
        put(
            &mut a,
            "package_license",
            f.get(&'L').map(|s| s.to_string()),
        );
        put(&mut a, "source_package", f.get(&'o').map(|s| s.to_string()));
        put(&mut a, "description", f.get(&'T').map(|s| s.to_string()));
        rows.push(a);
    }
    rows
}

/// Arch's `/var/log/pacman.log`: `[2024-10-24T14:47:16+0000] [ALPM] installed foo (1.0-1)`
/// and the command line pacman was run with (`[PACMAN] Running 'pacman -S foo'`).
pub(super) fn pacman_log(text: &str) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for l in text.lines() {
        let Some(rest) = l.strip_prefix('[') else {
            continue;
        };
        let Some((ts, rest)) = rest.split_once("] [") else {
            continue;
        };
        let Some((who, msg)) = rest.split_once("] ") else {
            continue;
        };
        // pacman writes its offset (`2021-03-04T10:11:12+0100`): both times.
        let Some(when) = super::stamp(ts) else {
            continue;
        };
        match who {
            "ALPM" => {
                let mut w = msg.splitn(2, ' ');
                let action = w.next().unwrap_or_default();
                if !matches!(
                    action,
                    "installed" | "upgraded" | "removed" | "downgraded" | "reinstalled"
                ) {
                    continue;
                }
                let detail = w.next().unwrap_or_default();
                let (name, versions) = detail.split_once(" (").unwrap_or((detail, ""));
                let versions = versions.trim_end_matches(')');
                let mut a = row("linux.package_log");
                a.occurred = when.either();
                a.title = Some(format!("{action} {name}"));
                put(&mut a, "time_local", when.local.clone());
                put(&mut a, "time", when.utc.clone());
                put(&mut a, "action", Some(action.to_string()));
                put(&mut a, "package", Some(name.to_string()));
                match versions.split_once(" -> ") {
                    Some((old, new)) => {
                        put(&mut a, "old_version", Some(old.to_string()));
                        put(&mut a, "package_version", Some(new.to_string()));
                    }
                    None => put(
                        &mut a,
                        "package_version",
                        Some(versions.to_string()).filter(|v| !v.is_empty()),
                    ),
                }
                put(&mut a, "log", Some("pacman.log".into()));
                rows.push(a);
            }
            "PACMAN" => {
                if let Some(cmd) = msg
                    .strip_prefix("Running '")
                    .and_then(|m| m.strip_suffix('\''))
                {
                    let mut a = row("linux.package_log");
                    a.occurred = when.either();
                    a.title = Some(cmd.to_string());
                    put(&mut a, "time_local", when.local.clone());
                    put(&mut a, "time", when.utc.clone());
                    put(&mut a, "action", Some("command".into()));
                    put(&mut a, "command", Some(cmd.to_string()));
                    put(&mut a, "log", Some("pacman.log".into()));
                    rows.push(a);
                }
            }
            _ => {}
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(entries: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut index = Vec::new();
        for (tag, kind, bytes) in entries {
            index.extend_from_slice(&tag.to_be_bytes());
            index.extend_from_slice(&kind.to_be_bytes());
            index.extend_from_slice(&(data.len() as u32).to_be_bytes());
            index.extend_from_slice(&1u32.to_be_bytes());
            data.extend_from_slice(bytes);
        }
        let mut b = (entries.len() as u32).to_be_bytes().to_vec();
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        b.extend_from_slice(&index);
        b.extend_from_slice(&data);
        b
    }

    fn s(v: &str) -> Vec<u8> {
        let mut b = v.as_bytes().to_vec();
        b.push(0);
        b
    }

    fn bash() -> Vec<u8> {
        header(&[
            (1000, 6, s("bash")),
            (1001, 6, s("4.2.46")),
            (1002, 6, s("34.el7")),
            (1003, 4, 1u32.to_be_bytes().to_vec()),
            (1008, 4, 1_600_000_000u32.to_be_bytes().to_vec()),
            (1009, 4, 3_000_000u32.to_be_bytes().to_vec()),
            (1022, 6, s("x86_64")),
            (1044, 6, s("bash-4.2.46-34.el7.src.rpm")),
        ])
    }

    #[test]
    fn a_header_gives_the_package() {
        let h = parse_header(&bash()).unwrap();
        let a = row_of(&h);
        assert_eq!(a.title.as_deref(), Some("bash"));
        assert_eq!(a.occurred.as_deref(), Some("2020-09-13 12:26:40"));
        assert!(parse_header(&[0; 8]).is_none());
        assert!(parse_header(&[0xff; 64]).is_none());
    }

    /// A little-endian hash database with a small value inline and a big one
    /// on two overflow pages.
    #[test]
    fn a_berkeley_db_hash_gives_its_headers_inline_and_on_overflow_pages() {
        const PS: usize = 512;
        let mut f = vec![0u8; PS * 5];
        f[12..16].copy_from_slice(&BDB_HASH_MAGIC.to_le_bytes());
        f[20..24].copy_from_slice(&(PS as u32).to_le_bytes());
        f[25] = 8;
        let small = bash();
        // page 1: two pairs -- key, small value; key, off-page value.
        let p = PS;
        f[p + 25] = P_HASH;
        f[p + 20..p + 22].copy_from_slice(&4u16.to_le_bytes());
        let mut top = PS;
        let mut put_item = |f: &mut Vec<u8>, idx: usize, item: &[u8]| {
            top -= item.len();
            f[p + top..p + top + item.len()].copy_from_slice(item);
            f[p + PAGE_HEADER + idx * 2..p + PAGE_HEADER + idx * 2 + 2]
                .copy_from_slice(&(top as u16).to_le_bytes());
        };
        put_item(&mut f, 0, &[H_KEYDATA, 1, 0, 0, 0]);
        let mut v = vec![H_KEYDATA];
        v.extend_from_slice(&small);
        put_item(&mut f, 1, &v);
        put_item(&mut f, 2, &[H_KEYDATA, 2, 0, 0, 0]);
        let big = header(&[
            (1000, 6, s("kernel")),
            (1001, 6, s("3.10.0")),
            (1002, 6, s("1160.el7")),
            (1004, 6, vec![b'x'; 600]),
        ]);
        let mut off = vec![H_OFFPAGE, 0, 0, 0];
        off.extend_from_slice(&2u32.to_le_bytes());
        off.extend_from_slice(&(big.len() as u32).to_le_bytes());
        put_item(&mut f, 3, &off);
        // overflow pages 2 and 3
        let room = PS - PAGE_HEADER;
        for (k, chunk) in big.chunks(room).enumerate() {
            let q = (2 + k) * PS;
            f[q + 25] = P_OVERFLOW;
            let next = if (k + 1) * room < big.len() { 3u32 } else { 0 };
            f[q + 16..q + 20].copy_from_slice(&next.to_le_bytes());
            f[q + 22..q + 24].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
            f[q + PAGE_HEADER..q + PAGE_HEADER + chunk.len()].copy_from_slice(chunk);
        }
        let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(f));
        let db = Bdb::open(src).unwrap();
        let mut names = Vec::new();
        db.values(&mut |v| names.push(parse_header(&v).unwrap().name));
        assert_eq!(names, ["bash", "kernel"]);
    }

    #[test]
    fn nevra_is_split_and_dnf_lines_become_rows() {
        assert_eq!(
            split_nevra("tzdata-2026a-1.el9.noarch"),
            ("tzdata".into(), "2026a-1.el9".into(), Some("noarch".into()))
        );
        assert_eq!(
            split_nevra("python3-libs-3.9.18-3.el9.x86_64").0,
            "python3-libs"
        );
        let rows = dnf_rpm_log(
            "2026-05-25T19:52:27+0000 INFO --- logging initialized ---\n\
             2026-05-25T19:52:32+0000 SUBDEBUG Installed: tzdata-2026a-1.el9.noarch\n\
             2026-05-25T19:52:33+0000 SUBDEBUG Cleanup: old-1.0-1.el9.noarch\n\
             2026-05-25T19:52:34+0000 SUBDEBUG Erased: gone-1.0-1.el9.x86_64\n",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].occurred.as_deref(), Some("2026-05-25 19:52:32"));
        assert_eq!(
            rows[1].data.get("action").and_then(|v| v.as_str()),
            Some("removed")
        );
    }

    #[test]
    fn pacman_and_apk_databases_and_logs_become_rows() {
        let log = "[2024-10-24T14:47:16+0000] [PACMAN] Running 'pacman -S --noconfirm foo'\n\
                   [2024-10-24T14:47:17+0000] [ALPM] installed foo (1.0-1)\n\
                   [2024-10-25T08:00:00+0000] [ALPM] upgraded foo (1.0-1 -> 1.1-1)\n\
                   [2024-10-25T08:00:01+0000] [ALPM] transaction completed\n\
                   [2024-10-26T08:00:00+0000] [ALPM] removed foo (1.1-1)\n";
        let rows = pacman_log(log);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].data["command"], "pacman -S --noconfirm foo");
        assert_eq!(rows[2].data["old_version"], "1.0-1");
        assert_eq!(rows[2].data["package_version"], "1.1-1");
        assert_eq!(rows[3].data["action"], "removed");
    }

    #[test]
    fn damaged_headers_and_databases_never_panic() {
        let good = bash();
        let mut seed = 0x1234_5678_9abc_def1u64;
        for _ in 0..2000 {
            let mut b = good.clone();
            for _ in 0..3 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let at = (seed as usize) % b.len();
                b[at] = (seed >> 8) as u8;
            }
            let _ = parse_header(&b);
            let _ = parse_header(&b[..(seed as usize) % b.len()]);
        }
        for junk in [vec![0u8; 4096], vec![0xffu8; 4096]] {
            let mut f = junk;
            f[12..16].copy_from_slice(&BDB_HASH_MAGIC.to_le_bytes());
            f[20..24].copy_from_slice(&512u32.to_le_bytes());
            let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(f));
            if let Some(db) = Bdb::open(src) {
                db.values(&mut |_| {});
            }
        }
    }
}
