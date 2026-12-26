//! Wire contract between the unprivileged Forensics app and the privileged
//! `forensics-device-helper` process (cahier des charges §23 Phase 2).
//!
//! This crate is deliberately dependency-light (serde + postcard only, no OS
//! bindings, no dependency on `forensics-core` or `tauri`) so both sides of
//! the privilege boundary can depend on it without either pulling in the
//! other's dependency tree — the helper's whole point is a small, auditable
//! footprint since it is the only part of the application that ever runs
//! elevated.

use std::io::{self, Read, Write};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// Bumped on any breaking change to [`Request`]/[`Response`]. A client and
/// helper that disagree refuse to talk rather than guessing at
/// compatibility — see [`Request::Hello`].
pub const PROTOCOL_VERSION: u32 = 2;

/// Guards the length prefix in [`read_message`] against a corrupted or
/// hostile value forcing a huge allocation before any data has even been
/// validated.
pub const MAX_MESSAGE_BYTES: u32 = 16 * 1024 * 1024;

/// Largest `ReadAt::length` the helper serves -- comfortably below
/// [`MAX_MESSAGE_BYTES`] once framing is added, since a `Data` response
/// that doesn't fit would fail to send and end the whole session. Clients
/// split bigger reads (`PhysicalDeviceSource::read_at`).
pub const MAX_READ_BYTES: u32 = 12 * 1024 * 1024;

/// An opaque, helper-issued handle to a device opened via
/// [`Request::OpenDevice`]. Callers never construct one themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceHandle(pub u32);

/// Distinguishes a whole physical disk (the raw device a helper actually
/// opens) from a logical volume/partition living on one. Both are readable
/// the same way (the helper just opens a different, OS-reported raw node),
/// but the UI groups logical entries under their physical parent instead of
/// listing everything flat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    Physical,
    Logical,
}

impl DeviceKind {
    /// Classifies a macOS disk identifier (`"disk3"` or `"disk3s1"`) and,
    /// for a volume, returns its whole-disk parent's `device_id`. Always
    /// resolves to the top-level `"diskN"` parent even for a deeper
    /// identifier (e.g. an APFS snapshot `"disk2s1s1"`), since callers only
    /// ever build a two-level tree (physical disk -> its volumes). Shared
    /// by both sides of the privilege boundary — `forensics-core`'s
    /// unprivileged listing and `forensics-device-helper`'s privileged
    /// one — since it's pure string parsing with no OS dependency, unlike
    /// the raw device access those two deliberately implement separately.
    pub fn from_macos_disk_id(disk_id: &str) -> (DeviceKind, Option<String>) {
        let Some(rest) = disk_id.strip_prefix("disk") else {
            return (DeviceKind::Physical, None);
        };
        match rest.find('s') {
            Some(pos) if pos > 0 && rest[..pos].chars().all(|c| c.is_ascii_digit()) => (
                DeviceKind::Logical,
                Some(format!("/dev/disk{}", &rest[..pos])),
            ),
            _ => (DeviceKind::Physical, None),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// OS-native identifier: `"\\.\PhysicalDrive1"` on Windows,
    /// `"/dev/disk4"` on macOS. For a logical volume: `"\\.\D:"` on
    /// Windows, `"/dev/disk4s1"` on macOS.
    pub device_id: String,
    pub display_name: String,
    /// Manufacturer, e.g. `"APPLE"`, `"Samsung"` -- kept separate from
    /// `model` since every OS backend that has one at all exposes it as
    /// its own distinct string (macOS: `DeviceVendor` vs. `DeviceModel`;
    /// Windows: `VendorId` vs. `ProductId`; Linux: sysfs `device/vendor`
    /// vs. `device/model`), never pre-combined. `None` is a real, expected
    /// outcome on some hardware, not just a fallback -- on Apple Silicon,
    /// DiskArbitration's `DeviceVendor` is an empty string for the
    /// internal NVMe SSD (confirmed on real hardware), which instead
    /// folds the vendor into `model` itself (e.g. `"APPLE SSD AP2048Q"`).
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    /// e.g. `"USB"`, `"SATA"`, `"NVMe"` — best-effort, may be `None`.
    pub bus_type: Option<String>,
    pub size_bytes: u64,
    pub sector_size: u32,
    pub is_removable: bool,
    pub kind: DeviceKind,
    /// `device_id` of the whole physical disk this volume lives on. `None`
    /// for `DeviceKind::Physical` entries, always `Some` for
    /// `DeviceKind::Logical` ones.
    pub parent_device_id: Option<String>,
    /// Flagged by the OS as reserved for its own internal use (macOS:
    /// `diskutil`'s `OSInternalMedia` — e.g. the ISC/boot-chain partition
    /// on Apple Silicon's "Apple Fabric" internal SSDs). This is
    /// *advisory only*, not a hard block: it's been observed both on a
    /// partition that raw reads succeed against and on one that macOS
    /// refuses with `EPERM` at the hardware/firmware level, so it does
    /// not reliably predict actual raw-read permission — the UI should
    /// warn, not disable, and let the normal open flow (and its error
    /// message on failure) be the actual source of truth. `false` on
    /// platforms/devices with no such concept.
    pub is_os_reserved: bool,
    /// `true` for an APFS snapshot (macOS: a `MountedSnapshots` entry on a
    /// volume, e.g. the sealed system snapshot backing the live boot
    /// volume). `display_name` is then the snapshot's own name, not its
    /// parent volume's. Always `false` on platforms/devices with no
    /// snapshot concept.
    pub is_snapshot: bool,
    /// A durable identifier for a volume (macOS: `diskutil`'s
    /// `VolumeUUID`), unlike `device_id` — on macOS, opening a volume
    /// unmounts it for exclusive raw access, and the OS can reassign it a
    /// new `device_id` (e.g. `disk3s1` -> `disk5s1`) on remount,
    /// especially for synthesized APFS volumes. Callers that need to
    /// recognize "the same volume" across such a remount (e.g. dedup)
    /// should prefer this over `device_id` when it's `Some`. `None` for a
    /// whole physical disk (no filesystem/volume identity to report) and
    /// on platforms with no equivalent concept -- Windows' volume GUID
    /// path is already durable and used directly as `device_id`, so it
    /// has no separate need for this field.
    pub volume_uuid: Option<String>,
    /// The filesystem `diskutil` reports on this volume (e.g. `"APFS"`,
    /// `"ExFAT"`, `"NTFS"`) -- queried through the OS's already-mounted
    /// filesystem driver (DiskArbitration/IOKit), never through a raw
    /// device read, so it's available even for a volume raw reads can't
    /// touch (the running system's own boot volume, or any other one the
    /// OS keeps busy -- see `OpenDevice::Failed` in the privileged
    /// helper). `None` for a whole physical disk, an unformatted volume,
    /// and on platforms with no equivalent unprivileged query.
    pub filesystem_name: Option<String>,
    /// Bytes actually in use on this volume (macOS: `diskutil`'s
    /// `CapacityInUse`). Same unprivileged, mount-driver-backed source as
    /// `filesystem_name` above. `None` where that isn't available.
    pub used_bytes: Option<u64>,
    /// Bytes free. On APFS, an individual volume's own `FreeSpace` is
    /// often `0` -- free space belongs to the *container*, shared across
    /// all its volumes -- so this prefers the container-level figure
    /// (`APFSContainerFree`) when the volume's own reads as zero.
    pub free_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    /// Must be the first message on a fresh connection. The helper replies
    /// with [`Response::Hello`] or closes the connection on a version
    /// mismatch — never attempts best-effort compatibility across versions.
    Hello {
        client_protocol_version: u32,
    },
    /// Privileged, authoritative device listing (distinct from
    /// `forensics_core::datasource::device_enum::list_devices`, which is
    /// unprivileged and does not require a helper connection at all).
    ListDevices,
    OpenDevice {
        device_id: String,
    },
    ReadAt {
        handle: DeviceHandle,
        offset: u64,
        length: u32,
    },
    CloseDevice {
        handle: DeviceHandle,
    },
    /// Heartbeat, also used to keep the helper's idle-exit timer from
    /// firing while a device is open but momentarily idle.
    Ping,
    // Deliberately no write/format/erase variant of any kind, ever — the
    // same "no write method exists" guarantee `DataSource` gives at the
    // Rust trait level, mirrored here at the wire level so a bug anywhere
    // upstream cannot even construct a request that could write.
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    Hello {
        helper_protocol_version: u32,
        helper_pid: u32,
    },
    Devices(Vec<DeviceInfo>),
    Opened {
        handle: DeviceHandle,
        /// Re-derived from the just-opened device by the privileged side —
        /// authoritative, never copied from an earlier unprivileged listing
        /// (whose geometry is not trusted for alignment-sensitive reads).
        /// Boxed so this variant doesn't dominate `Response`'s stack size
        /// (`DeviceInfo` has grown several `Option<String>`/`Option<u64>`
        /// fields; every other variant is much smaller).
        info: Box<DeviceInfo>,
    },
    Data {
        bytes_read: u32,
        // `serde`'s default `Vec<u8>` (de)serialization goes through the
        // generic sequence path -- one `serialize_element`/`next_element`
        // call per byte, not a bulk copy. For a multi-MiB read that's
        // millions of individual calls instead of one memcpy, measured to
        // cost whole *seconds* per chunk (worse in a debug build, but
        // still real in release) even though the actual disk read and the
        // wire transfer underneath are each single-digit milliseconds.
        // `serde_bytes` tells serde to treat this field as a raw byte
        // blob instead.
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    Closed,
    Pong,
    Err(ProtocolError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProtocolError {
    VersionMismatch { helper: u32, client: u32 },
    DeviceNotFound(String),
    UnknownHandle(u32),
    Io(String),
    Unsupported,
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtocolError::VersionMismatch { helper, client } => write!(
                f,
                "protocol version mismatch: helper={helper} client={client}"
            ),
            ProtocolError::DeviceNotFound(id) => write!(f, "device not found: {id}"),
            ProtocolError::UnknownHandle(h) => write!(f, "unknown device handle: {h}"),
            ProtocolError::Io(msg) => write!(f, "I/O error: {msg}"),
            ProtocolError::Unsupported => write!(f, "unsupported on this platform"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Writes `msg` as a `u32` little-endian length prefix followed by its
/// postcard encoding (bincode until protocol version 2: unmaintained,
/// RUSTSEC-2025-0141).
pub fn write_message<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let body =
        postcard::to_stdvec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() as u64 > MAX_MESSAGE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "message exceeds MAX_MESSAGE_BYTES",
        ));
    }
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

/// Reads one length-prefixed postcard message. Rejects an oversized length
/// prefix before allocating the buffer for it.
pub fn read_message<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut len_bytes = [0u8; 4];
    r.read_exact(&mut len_bytes)?;
    let len = u32::from_le_bytes(len_bytes);
    if len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message length exceeds MAX_MESSAGE_BYTES",
        ));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    postcard::from_bytes(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn round_trips_every_request_variant() {
        let requests = vec![
            Request::Hello {
                client_protocol_version: PROTOCOL_VERSION,
            },
            Request::ListDevices,
            Request::OpenDevice {
                device_id: "/dev/disk4".into(),
            },
            Request::ReadAt {
                handle: DeviceHandle(7),
                offset: 512,
                length: 4096,
            },
            Request::CloseDevice {
                handle: DeviceHandle(7),
            },
            Request::Ping,
        ];

        for req in requests {
            let mut buf = Vec::new();
            write_message(&mut buf, &req).unwrap();
            let mut cursor = Cursor::new(buf);
            let decoded: Request = read_message(&mut cursor).unwrap();
            assert_eq!(format!("{decoded:?}"), format!("{req:?}"));
        }
    }

    #[test]
    fn round_trips_every_response_variant() {
        let responses = vec![
            Response::Hello {
                helper_protocol_version: PROTOCOL_VERSION,
                helper_pid: 1234,
            },
            Response::Devices(vec![DeviceInfo {
                device_id: "/dev/disk4".into(),
                display_name: "External USB".into(),
                vendor: None,
                model: Some("Generic Flash Disk".into()),
                serial: None,
                bus_type: Some("USB".into()),
                size_bytes: 32_000_000_000,
                sector_size: 512,
                is_removable: true,
                is_os_reserved: false,
                is_snapshot: false,
                kind: DeviceKind::Physical,
                parent_device_id: None,
                volume_uuid: None,
                filesystem_name: None,
                used_bytes: None,
                free_bytes: None,
            }]),
            Response::Opened {
                handle: DeviceHandle(1),
                info: Box::new(DeviceInfo {
                    device_id: "/dev/disk4s1".into(),
                    display_name: "External USB".into(),
                    vendor: None,
                    model: None,
                    serial: None,
                    bus_type: None,
                    size_bytes: 32_000_000_000,
                    sector_size: 512,
                    is_removable: true,
                    is_os_reserved: false,
                    is_snapshot: false,
                    kind: DeviceKind::Logical,
                    parent_device_id: Some("/dev/disk4".into()),
                    volume_uuid: Some("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into()),
                    filesystem_name: Some("APFS".into()),
                    used_bytes: Some(12_000_000_000),
                    free_bytes: Some(20_000_000_000),
                }),
            },
            Response::Data {
                bytes_read: 3,
                data: vec![1, 2, 3],
            },
            Response::Closed,
            Response::Pong,
            Response::Err(ProtocolError::DeviceNotFound("/dev/disk9".into())),
        ];

        for resp in responses {
            let mut buf = Vec::new();
            write_message(&mut buf, &resp).unwrap();
            let mut cursor = Cursor::new(buf);
            let decoded: Response = read_message(&mut cursor).unwrap();
            assert_eq!(format!("{decoded:?}"), format!("{resp:?}"));
        }
    }

    #[test]
    fn rejects_oversized_length_prefix_before_allocating() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(MAX_MESSAGE_BYTES + 1).to_le_bytes());
        // No body bytes follow — if read_message tried to allocate first it
        // would still fail on read_exact, but a correct implementation must
        // reject based on the length prefix alone, without ever sizing a
        // buffer to the hostile value.
        let mut cursor = Cursor::new(buf);
        let result: io::Result<Request> = read_message(&mut cursor);
        assert!(result.is_err());
    }

    #[test]
    fn no_write_variant_exists_in_request() {
        // Compile-time guarantee, exercised here only to document intent:
        // matching exhaustively on every current Request variant with no
        // wildcard arm means adding a hypothetical write-capable variant
        // later would force this test (and every other exhaustive match in
        // the codebase) to be updated deliberately, not silently.
        fn assert_no_write(req: &Request) {
            match req {
                Request::Hello { .. }
                | Request::ListDevices
                | Request::OpenDevice { .. }
                | Request::ReadAt { .. }
                | Request::CloseDevice { .. }
                | Request::Ping => {}
            }
        }
        assert_no_write(&Request::Ping);
    }

    #[test]
    fn from_macos_disk_id_distinguishes_whole_disks_from_volumes() {
        assert_eq!(
            DeviceKind::from_macos_disk_id("disk3"),
            (DeviceKind::Physical, None)
        );
        assert_eq!(
            DeviceKind::from_macos_disk_id("disk3s1"),
            (DeviceKind::Logical, Some("/dev/disk3".to_string()))
        );
        // Nested identifiers (e.g. an APFS snapshot) still resolve to their
        // top-level whole disk, not the intermediate volume.
        assert_eq!(
            DeviceKind::from_macos_disk_id("disk2s1s1"),
            (DeviceKind::Logical, Some("/dev/disk2".to_string()))
        );
    }
}
