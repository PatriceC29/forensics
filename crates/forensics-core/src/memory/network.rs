//! The network endpoints a Windows kernel holds: the sockets that listen (`TcpL`),
//! the ones bound to a port (`TcpE`) and the UDP endpoints (`UdpA`), found by their
//! pool tag in the physical memory and read with the layout of the build.
//!
//! **The layout is not in Microsoft's public PDB** (`tcpip.pdb` has no types), so
//! it cannot come from `data/windows-structs.json`: the offsets below were found
//! on a live dump of a Windows 11 ARM64 (build 26300) against what the machine
//! said at the same moment (`Get-NetTCPConnection`, `Get-NetUDPEndpoint`), and
//! they are known **only for the builds listed in `LAYOUTS`**. Another build is
//! *said* (nothing is guessed: a wrong offset is a wrong port, and a port is
//! evidence).
//!
//! What is read: the owner (the `EPROCESS` pointer, checked by finding that process
//! among the ones the image holds), the address family and the local port; and,
//! from **AFD's socket records** (`AfdX`, 192 or 224 bytes: the family, type and
//! protocol, then the local and the remote `sockaddr`), the address a socket is
//! bound to and **the remote end of a connection** -- joined to an endpoint by its
//! protocol and port. A connected socket no endpoint claims is a row of its own,
//! without a process. **Not read**: the remote end of an IPv6 socket (its place was
//! not checked), the address a connection *left from* (AFD keeps the one the socket
//! was bound to: `0.0.0.0`), and anything a kernel driver holds without AFD (NetBT's
//! `10.211.55.3:139`).

use std::collections::HashMap;
use std::sync::Arc;

use crate::datasource::DataSource;

use super::processes::for_each_chunk;

/// Where a field is, from the start of the pool block (its 16-byte header included).
#[derive(Debug, Clone, Copy)]
pub struct Fields {
    pub tag: &'static [u8; 4],
    /// The `EPROCESS` pointer of the owner.
    pub owner: usize,
    /// `AF_INET` (2) or `AF_INET6` (23), 16 bits, little endian.
    pub family: usize,
    /// The local port, 16 bits, **big endian** (network order).
    pub port: usize,
    pub protocol: &'static str,
    pub state: &'static str,
}

/// AFD's socket record (`AfdX`, non-paged pool type 0x0b).
#[derive(Debug, Clone, Copy)]
pub struct Afd {
    /// `AF_INET` (2) / `AF_INET6` (23), 32 bits.
    pub family: usize,
    /// `IPPROTO_TCP` (6) / `IPPROTO_UDP` (17), 32 bits.
    pub protocol: usize,
    /// The local `sockaddr` (family, port in network order, address).
    pub local: usize,
    /// The remote `sockaddr` of an IPv4 socket.
    pub remote_v4: usize,
}

/// What a build has.
#[derive(Debug)]
pub struct Layout {
    /// The kernel's PDB key (`memory.symbols`).
    pub key: &'static str,
    pub what: &'static str,
    pub fields: [Fields; 3],
    pub afd: Afd,
}

pub const LAYOUTS: &[Layout] = &[Layout {
    key: "C88DB4308AC30EFB39144EB14B6C63301",
    what: "Windows 11 ARM64, build 26300",
    fields: [
        // Bound sockets: a `TcpE` with a port (the ones without are the endpoints a
        // listener or a connection holds).
        Fields {
            tag: b"TcpE",
            owner: 0x38,
            family: 0x80,
            port: 0x82,
            protocol: "TCP",
            state: "Bound",
        },
        Fields {
            tag: b"TcpL",
            owner: 0x48,
            family: 0x88,
            port: 0x8a,
            protocol: "TCP",
            state: "Listen",
        },
        Fields {
            tag: b"UdpA",
            owner: 0x40,
            family: 0xbe,
            port: 0xb8,
            protocol: "UDP",
            state: "",
        },
    ],
    afd: Afd {
        family: 0x14,
        protocol: 0x1c,
        local: 0x90,
        remote_v4: 0xa0,
    },
}];

pub fn layout(key: &str) -> Option<&'static Layout> {
    LAYOUTS.iter().find(|l| l.key.eq_ignore_ascii_case(key))
}

/// Bytes kept of each block: the furthest field, with room.
const BLOCK: usize = 0x1c0;

/// A block with a pool tag of the network, not yet read.
pub struct Candidate {
    pub address: u64,
    pub tag: [u8; 4],
    pub block: Vec<u8>,
}

/// Every block of physical memory that carries one of the tags: a pool header is on
/// a 16-byte boundary, its tag 4 bytes in, and (non-paged pool) its type byte is 2.
pub fn scan(
    source: &Arc<dyn DataSource>,
    cancel: &(dyn Fn() -> bool + Sync),
    progress: &(dyn Fn(u64) + Sync),
) -> (Vec<Candidate>, bool) {
    let (parts, cancelled) = for_each_chunk(source, cancel, progress, &|buf, end, from| {
        let mut out = Vec::new();
        let mut q = 0usize;
        while q < end && q + BLOCK <= buf.len() {
            let tag = &buf[q + 4..q + 8];
            if ((buf[q + 3] == 2 && matches!(tag, b"TcpE" | b"TcpL" | b"UdpA"))
                || (buf[q + 3] == 0x0b && tag == b"AfdX"))
                && out.len() < CAP_PER_CHUNK
            {
                out.push(Candidate {
                    address: from + q as u64,
                    tag: [tag[0], tag[1], tag[2], tag[3]],
                    block: buf[q..q + BLOCK].to_vec(),
                });
            }
            q += 16;
        }
        out
    });
    (parts.into_iter().flatten().collect(), cancelled)
}

/// A chunk of 16 MiB holds at most this many (a real one holds a few).
const CAP_PER_CHUNK: usize = 20_000;

/// One endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub address: u64,
    pub protocol: &'static str,
    pub state: &'static str,
    /// 4 or 6 when the structure says.
    pub ip_version: Option<u8>,
    pub port: u16,
    /// Who owns it; none for a socket only AFD's record tells of.
    pub pid: Option<u64>,
    pub process: Option<String>,
    /// The address the socket is bound to, from AFD's record.
    pub local_address: Option<String>,
    /// The remote end, from AFD's record (IPv4).
    pub remote: Option<(String, u16)>,
    /// The blocks of memory that hold the same endpoint.
    pub copies: u64,
}

/// An AFD socket record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Socket {
    address: u64,
    ip_version: u8,
    /// 6 or 17.
    protocol: u8,
    local: String,
    port: u16,
    remote: Option<(String, u16)>,
}

fn ip_text(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(format!(
            "{}.{}.{}.{}",
            bytes[0], bytes[1], bytes[2], bytes[3]
        )),
        16 => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).to_string()),
        _ => None,
    }
}

/// What an `AfdX` block says, when it is a socket that has a port.
fn socket(c: &Candidate, afd: &Afd) -> Option<Socket> {
    let size = usize::from(c.block[2]) * 16;
    let word = |at: usize| {
        c.block
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let half = |at: usize| {
        c.block
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let ip_version = match word(afd.family)? {
        2 => 4,
        23 => 6,
        _ => return None,
    };
    let protocol = match word(afd.protocol)? {
        6 => 6,
        17 => 17,
        _ => return None,
    };
    // The record's size is told by its family: 192 bytes, 224 for IPv6.
    if size != if ip_version == 4 { 192 } else { 224 } {
        return None;
    }
    // The local sockaddr: the family again, the port (network order), the address.
    let family = half(afd.local)?;
    let port = u16::from_be_bytes([*c.block.get(afd.local + 2)?, *c.block.get(afd.local + 3)?]);
    if u32::from(family) != word(afd.family)? || port == 0 {
        return None;
    }
    let (local, remote) = if ip_version == 4 {
        let local = ip_text(c.block.get(afd.local + 4..afd.local + 8)?)?;
        let r = afd.remote_v4;
        let remote = (half(r)? == 2)
            .then(|| {
                let port = u16::from_be_bytes([*c.block.get(r + 2)?, *c.block.get(r + 3)?]);
                let ip = ip_text(c.block.get(r + 4..r + 8)?)?;
                (port != 0).then_some((ip, port))
            })
            .flatten();
        (local, remote)
    } else {
        (ip_text(c.block.get(afd.local + 8..afd.local + 24)?)?, None)
    };
    Some(Socket {
        address: c.address,
        ip_version,
        protocol,
        local,
        port,
        remote,
    })
}

/// Reads `candidates` with `layout`. `owner_of` says who an `EPROCESS` pointer
/// belongs to (its number and name) -- a pointer that is nobody's is a stale block
/// or a lookalike, and is dropped. The same endpoint found in several blocks is
/// one row, with the number of copies.
pub fn read(
    candidates: &[Candidate],
    layout: &Layout,
    owner_of: &mut dyn FnMut(u64) -> Option<(u64, String)>,
) -> Vec<Endpoint> {
    let mut found: Vec<Endpoint> = Vec::new();
    let mut index: HashMap<(&'static str, &'static str, Option<u8>, u16, u64), usize> =
        HashMap::new();
    let mut sockets: Vec<Socket> = Vec::new();
    for c in candidates {
        if &c.tag == b"AfdX" {
            if let Some(s) = socket(c, &layout.afd) {
                if !sockets.iter().any(|d| {
                    (d.ip_version, d.protocol, &d.local, d.port, &d.remote)
                        == (s.ip_version, s.protocol, &s.local, s.port, &s.remote)
                }) {
                    sockets.push(s);
                }
            }
            continue;
        }
        let Some(f) = layout.fields.iter().find(|f| *f.tag == c.tag) else {
            continue;
        };
        let word = |at: usize| {
            c.block
                .get(at..at + 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
        };
        let half = |at: usize| c.block.get(at..at + 2).map(|b| [b[0], b[1]]);
        let (Some(owner), Some(port), Some(family)) = (word(f.owner), half(f.port), half(f.family))
        else {
            continue;
        };
        let port = u16::from_be_bytes(port);
        // A kernel pointer, 8-aligned; a bound or listening socket has a port.
        if owner >> 47 != 0x1ffff || owner & 7 != 0 || port == 0 {
            continue;
        }
        let Some((pid, process)) = owner_of(owner) else {
            continue;
        };
        let ip_version = match u16::from_le_bytes(family) {
            2 => Some(4),
            23 => Some(6),
            _ => None,
        };
        let key = (f.protocol, f.state, ip_version, port, pid);
        match index.get(&key) {
            Some(&i) => found[i].copies += 1,
            None => {
                index.insert(key, found.len());
                found.push(Endpoint {
                    address: c.address,
                    protocol: f.protocol,
                    state: f.state,
                    ip_version,
                    port,
                    pid: Some(pid),
                    process: Some(process),
                    local_address: None,
                    remote: None,
                    copies: 1,
                });
            }
        }
    }
    // The address and the remote end, from AFD's records: an endpoint takes the
    // socket of its protocol and port (of its family, when it says; a listener only
    // one that is not connected -- a connection it accepted has the same port).
    let mut used = vec![false; sockets.len()];
    for e in &mut found {
        let protocol = if e.protocol == "TCP" { 6 } else { 17 };
        let candidates = sockets.iter().enumerate().filter(|(_, s)| {
            s.protocol == protocol
                && s.port == e.port
                && e.ip_version.is_none_or(|v| v == s.ip_version)
                && (e.state != "Listen" || s.remote.is_none())
        });
        // One that is connected is the more telling.
        let best = candidates
            .clone()
            .find(|(_, s)| s.remote.is_some())
            .or_else(|| candidates.clone().next());
        if let Some((i, s)) = best {
            used[i] = true;
            e.local_address = Some(s.local.clone());
            e.remote = s.remote.clone();
        }
    }
    // A connected socket nobody claimed: the memory still tells where it went.
    for (s, used) in sockets.iter().zip(&used) {
        if *used || s.remote.is_none() {
            continue;
        }
        found.push(Endpoint {
            address: s.address,
            protocol: if s.protocol == 6 { "TCP" } else { "UDP" },
            state: "Socket",
            ip_version: Some(s.ip_version),
            port: s.port,
            pid: None,
            process: None,
            local_address: Some(s.local.clone()),
            remote: s.remote.clone(),
            copies: 1,
        });
    }
    found.sort_by_key(|e| (e.protocol, e.port, e.pid, e.ip_version));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(tag: &[u8; 4], f: &Fields, owner: u64, family: u16, port: u16) -> Candidate {
        let mut b = vec![0u8; BLOCK];
        b[3] = 2;
        b[4..8].copy_from_slice(tag);
        b[f.owner..f.owner + 8].copy_from_slice(&owner.to_le_bytes());
        b[f.family..f.family + 2].copy_from_slice(&family.to_le_bytes());
        b[f.port..f.port + 2].copy_from_slice(&port.to_be_bytes());
        Candidate {
            address: 0x1000,
            tag: *tag,
            block: b,
        }
    }

    #[test]
    fn an_endpoint_is_read_with_its_owner_and_copies_are_counted() {
        let l = &LAYOUTS[0];
        let owner = 0xffff_948b_9e0c_6080u64;
        let candidates = vec![
            block(b"TcpL", &l.fields[1], owner, 2, 445),
            block(b"TcpL", &l.fields[1], owner, 2, 445),
            block(b"TcpE", &l.fields[0], owner, 2, 49692),
            block(b"UdpA", &l.fields[2], owner, 23, 5355),
            // No port: an endpoint a listener holds.
            block(b"TcpE", &l.fields[0], owner, 0, 0),
            // Nobody's: a stale block.
            block(b"TcpL", &l.fields[1], 0xffff_948b_0000_0008, 2, 80),
            // Not a kernel pointer.
            block(b"TcpL", &l.fields[1], 0x1234, 2, 81),
        ];
        let mut owner_of = |p: u64| (p == owner).then(|| (4u64, "System".to_string()));
        let rows = read(&candidates, l, &mut owner_of);
        let summary: Vec<_> = rows
            .iter()
            .map(|e| {
                (
                    e.protocol,
                    e.state,
                    e.ip_version,
                    e.port,
                    e.pid.unwrap_or(0),
                    e.copies,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("TCP", "Listen", Some(4), 445, 4, 2),
                ("TCP", "Bound", Some(4), 49692, 4, 1),
                ("UDP", "", Some(6), 5355, 4, 1),
            ]
        );
    }

    fn afd(port: u16, local: [u8; 4], remote: Option<([u8; 4], u16)>, protocol: u32) -> Candidate {
        let a = &LAYOUTS[0].afd;
        let mut b = vec![0u8; BLOCK];
        b[2] = 12;
        b[3] = 0x0b;
        b[4..8].copy_from_slice(b"AfdX");
        b[a.family..a.family + 4].copy_from_slice(&2u32.to_le_bytes());
        b[a.protocol..a.protocol + 4].copy_from_slice(&protocol.to_le_bytes());
        b[a.local..a.local + 2].copy_from_slice(&2u16.to_le_bytes());
        b[a.local + 2..a.local + 4].copy_from_slice(&port.to_be_bytes());
        b[a.local + 4..a.local + 8].copy_from_slice(&local);
        if let Some((ip, p)) = remote {
            b[a.remote_v4..a.remote_v4 + 2].copy_from_slice(&2u16.to_le_bytes());
            b[a.remote_v4 + 2..a.remote_v4 + 4].copy_from_slice(&p.to_be_bytes());
            b[a.remote_v4 + 4..a.remote_v4 + 8].copy_from_slice(&ip);
        }
        Candidate {
            address: 0x2000,
            tag: *b"AfdX",
            block: b,
        }
    }

    #[test]
    fn afd_gives_the_address_and_the_remote_end_of_an_endpoint() {
        let l = &LAYOUTS[0];
        let owner = 0xffff_948b_9e0c_6080u64;
        let candidates = vec![
            block(b"TcpE", &l.fields[0], owner, 2, 49692),
            block(b"TcpL", &l.fields[1], owner, 2, 135),
            // The bound socket's record, connected; the listener's, and a connection
            // it accepted (same port, with a remote end).
            afd(49692, [0; 4], Some(([198, 51, 100, 7], 443)), 6),
            afd(135, [127, 0, 0, 1], None, 6),
            afd(135, [0; 4], Some(([10, 0, 0, 9], 50000)), 6),
            // Nobody's, and connected.
            afd(49985, [0; 4], Some(([192, 0, 2, 33], 443)), 6),
            // Nobody's, not connected: nothing to say.
            afd(5000, [0; 4], None, 17),
        ];
        let mut owner_of = |p: u64| (p == owner).then(|| (3452u64, "svchost.exe".to_string()));
        let rows = read(&candidates, l, &mut owner_of);
        let summary: Vec<_> = rows
            .iter()
            .map(|e| {
                (
                    e.state,
                    e.port,
                    e.pid,
                    e.local_address.clone().unwrap_or_default(),
                    e.remote.clone(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                // The connection the listener accepted: a row of its own.
                (
                    "Socket",
                    135,
                    None,
                    "0.0.0.0".into(),
                    Some(("10.0.0.9".into(), 50000))
                ),
                ("Listen", 135, Some(3452), "127.0.0.1".into(), None),
                (
                    "Bound",
                    49692,
                    Some(3452),
                    "0.0.0.0".into(),
                    Some(("198.51.100.7".into(), 443))
                ),
                (
                    "Socket",
                    49985,
                    None,
                    "0.0.0.0".into(),
                    Some(("192.0.2.33".into(), 443))
                ),
            ]
        );
    }

    #[test]
    fn only_the_known_builds_have_a_layout() {
        assert!(layout("c88db4308ac30efb39144eb14b6c63301").is_some());
        // The x64 build of the author's dump: its offsets were never checked.
        assert!(layout("B50E9A38E2FA57AF0D0AFE3814602A441").is_none());
    }

    #[test]
    fn the_scan_finds_a_tagged_block_on_a_16_byte_boundary() {
        let l = &LAYOUTS[0];
        let owner = 0xffff_948b_9e0c_6080u64;
        let mut image = vec![0u8; 1 << 16];
        let c = block(b"TcpL", &l.fields[1], owner, 2, 135);
        image[0x2230..0x2230 + BLOCK].copy_from_slice(&c.block);
        let source: Arc<dyn DataSource> =
            Arc::new(crate::datasource::memory::BytesSource::new(image));
        let (found, cancelled) = scan(&source, &|| false, &|_| {});
        assert!(!cancelled);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].address, 0x2230);
        assert_eq!(&found[0].tag, b"TcpL");
    }
}
