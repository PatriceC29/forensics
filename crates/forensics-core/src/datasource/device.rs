//! Physical-device `DataSource` backend (cahier des charges §23 Phase 2).
//!
//! Raw block-device access requires elevated OS privileges (admin/root) on
//! all three target platforms, so unlike [`file_source::FileDataSource`]
//! this backend never touches a real device handle itself — it only ever
//! talks to a separate, privileged helper process over the [`HelperTransport`]
//! trait. `forensics-core` stays agnostic of *how* that helper is launched,
//! elevated, or reached (that's `src-tauri`'s job, per OS); it only depends
//! on this trait and on `forensics-device-protocol`'s wire types.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

#[cfg(test)]
use forensics_device_protocol::DeviceKind;
use forensics_device_protocol::{DeviceHandle, DeviceInfo, Request, Response};

use super::provider::{OpenHint, SourceProvider};
use super::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

/// Blocking request/response transport to the privileged device helper.
/// Implemented in `src-tauri`, which owns the actual IPC connection and the
/// OS-specific elevation mechanism; everything in this module only depends
/// on the trait.
pub trait HelperTransport: Send + Sync {
    fn request(&self, req: Request) -> Result<Response, ForensicsError>;

    /// [`Self::request`], with the connection it went over: a helper started
    /// again numbers its handles from 1 again, so a handle is only good on
    /// the connection that gave it. 0 for a transport that never reconnects.
    fn request_tagged(&self, req: Request) -> Result<(Response, u64), ForensicsError> {
        Ok((self.request(req)?, 0))
    }

    /// `req` over connection `connection` only -- refused once the helper has
    /// been started again (its handle would name another device there).
    fn request_on(&self, connection: u64, req: Request) -> Result<Response, ForensicsError> {
        let _ = connection;
        self.request(req)
    }
}

/// Wraps a `HelperTransport` factory that only runs on the *first* real
/// request. Constructing a `PhysicalDeviceProvider` (which happens
/// unconditionally when `AppState` starts up) must never itself launch or
/// elevate the helper — only an actual `OpenDevice`/`ListDevices` request
/// through this wrapper does.
pub struct LazyHelperTransport {
    /// The connection and its number (1 for the first, then one more for
    /// each helper started again).
    inner: Mutex<Option<(Arc<dyn HelperTransport>, u64)>>,
    connections: std::sync::atomic::AtomicU64,
    connector: Box<dyn Fn() -> Result<Arc<dyn HelperTransport>, ForensicsError> + Send + Sync>,
}

impl LazyHelperTransport {
    pub fn new<F>(connector: F) -> Self
    where
        F: Fn() -> Result<Arc<dyn HelperTransport>, ForensicsError> + Send + Sync + 'static,
    {
        Self {
            inner: Mutex::new(None),
            connections: std::sync::atomic::AtomicU64::new(0),
            connector: Box::new(connector),
        }
    }
}

impl LazyHelperTransport {
    /// Connects if needed (never at construction time — see the struct's
    /// own doc comment) and sends `req` once. Split out of `request` so the
    /// retry below can call it a second time after eviction without
    /// duplicating the connect-or-reuse dance.
    fn send_once(&self, req: &Request) -> Result<(Response, u64), ForensicsError> {
        let (transport, connection) = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if guard.is_none() {
                let transport = (self.connector)()?;
                let n = self
                    .connections
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1;
                *guard = Some((transport, n));
            }
            // Clone the Arc and drop the lock before the (possibly slow)
            // I/O below, so only the "is it connected yet" check is guarded.
            let (t, n) = guard.as_ref().unwrap();
            (t.clone(), *n)
        };
        Ok((transport.request(req.clone())?, connection))
    }

    /// Drops the cached connection if it is still `connection` (another
    /// thread may already have replaced it).
    fn evict(&self, connection: Option<u64>) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if connection.is_none_or(|c| guard.as_ref().is_some_and(|(_, n)| *n == c)) {
            *guard = None;
        }
    }
}

impl HelperTransport for LazyHelperTransport {
    fn request(&self, req: Request) -> Result<Response, ForensicsError> {
        self.request_tagged(req).map(|(response, _)| response)
    }

    /// A request that carries a handle goes to the connection that gave the
    /// handle, never to a helper started since (no reconnection, no retry):
    /// the same number names another device there, or none.
    fn request_on(&self, connection: u64, req: Request) -> Result<Response, ForensicsError> {
        let transport = {
            let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            match guard.as_ref() {
                Some((t, n)) if *n == connection => t.clone(),
                _ => {
                    return Err(ForensicsError::HelperUnavailable(
                        "the device helper was started again since this device was opened: \
                         open it again"
                            .into(),
                    ))
                }
            }
        };
        let result = transport.request(req);
        if result.is_err() {
            self.evict(Some(connection));
        }
        result
    }

    fn request_tagged(&self, req: Request) -> Result<(Response, u64), ForensicsError> {
        let result = self.send_once(&req);
        // An `Err` here is always a transport-level failure (a broken pipe,
        // or a postcard schema mismatch against a helper process built from
        // an older version of the shared protocol struct) -- the
        // concrete `HelperTransport` impl (`HelperHandle` in `src-tauri`)
        // only ever returns `Err` for exactly that; a normal
        // application-level failure (e.g. "device not found") comes back
        // as `Ok(Response::Err(..))` instead, so this can't misfire on
        // those. Evict the cached connection and retry *once*,
        // transparently, rather than surfacing the error: the helper
        // process exits on its own after 60s with no device open (see
        // `forensics-device-helper::main`'s idle watchdog) -- normal, not a
        // crash -- and any flow that closes its device right after use
        // (acquisition, §19) routinely leaves the app idle past that
        // window before the next helper call, hitting a connection that's
        // merely gone to sleep as designed rather than actually broken.
        // Reconnecting relaunches the helper and re-does its `Hello`
        // handshake (`HelperHandle::request` inside `send_once`), so the
        // retried request goes out on a fully ready connection; the only
        // user-visible cost is a fresh elevation prompt if the OS requires
        // one. A second failure is treated as genuinely unavailable, not
        // retried further.
        if result.is_ok() {
            return result;
        }
        self.evict(None);
        let retry = self.send_once(&req);
        // Don't leave a connection that just failed twice in a row sitting
        // in the cache for a future call to trip over again -- if the
        // retry also failed, evict once more so the *next* call starts
        // from a fresh reconnect too, same as the very first attempt did.
        if retry.is_err() {
            self.evict(None);
        }
        retry
    }
}

fn to_io_error(e: ForensicsError) -> io::Error {
    io::Error::other(e.to_string())
}

fn device_attributes(info: &DeviceInfo) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    attrs.insert("device_id".into(), info.device_id.clone());
    if let Some(model) = &info.model {
        attrs.insert("model".into(), model.clone());
    }
    if let Some(serial) = &info.serial {
        attrs.insert("serial".into(), serial.clone());
    }
    if let Some(bus_type) = &info.bus_type {
        attrs.insert("bus_type".into(), bus_type.clone());
    }
    attrs.insert("removable".into(), info.is_removable.to_string());
    attrs.insert("sector_size".into(), info.sector_size.to_string());
    attrs
}

pub struct PhysicalDeviceSource {
    handle: DeviceHandle,
    /// The helper connection the handle belongs to.
    connection: u64,
    transport: Arc<dyn HelperTransport>,
    metadata: SourceMetadata,
    sector_size: u32,
}

impl PhysicalDeviceSource {
    pub(crate) fn new(
        handle: DeviceHandle,
        connection: u64,
        info: DeviceInfo,
        transport: Arc<dyn HelperTransport>,
    ) -> Self {
        let metadata = SourceMetadata {
            display_name: info.display_name.clone(),
            backend_kind: BackendKind::PhysicalDevice,
            origin_path: Some(info.device_id.clone().into()),
            size: info.size_bytes,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: device_attributes(&info),
        };
        Self {
            handle,
            connection,
            transport,
            sector_size: info.sector_size.max(1),
            metadata,
        }
    }
}

impl DataSource for PhysicalDeviceSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    /// Raw device reads must be sector-aligned. Any caller-supplied
    /// `(offset, buf.len())` — arbitrary, exactly like
    /// `FileDataSource::read_at` — is expanded to the containing aligned
    /// sector(s), read via a single IPC round trip, then the requested
    /// sub-range is copied back out.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        // One IPC round trip per `CHUNK` bytes: a single oversized `ReadAt`
        // would be refused by the helper (`MAX_READ_BYTES`).
        const CHUNK: usize = 8 * 1024 * 1024;
        let mut done = 0;
        while done < buf.len() {
            let want = (buf.len() - done).min(CHUNK);
            let n = self.read_chunk(offset + done as u64, &mut buf[done..done + want])?;
            done += n;
            if n < want {
                break;
            }
        }
        Ok(done)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    fn block_size_hint(&self) -> u32 {
        self.sector_size
    }
}

impl PhysicalDeviceSource {
    fn read_chunk(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let sector = self.sector_size as u64;
        let aligned_start = offset - (offset % sector);
        let aligned_end = offset
            .checked_add(buf.len() as u64)
            .map(|e| e.div_ceil(sector) * sector)
            .ok_or_else(|| io::Error::other("read past 2^64"))?;
        let aligned_len = (aligned_end - aligned_start) as u32;

        let response = self
            .transport
            .request_on(
                self.connection,
                Request::ReadAt {
                    handle: self.handle,
                    offset: aligned_start,
                    length: aligned_len,
                },
            )
            .map_err(to_io_error)?;

        match response {
            Response::Data { bytes_read, data } => {
                let skip = (offset - aligned_start) as usize;
                let available = (bytes_read as usize).min(data.len());
                // Past the device's end (an offset within its last sector, or
                // beyond): nothing, never a slice starting after the data.
                if available <= skip {
                    return Ok(0);
                }
                let n = (available - skip).min(buf.len());
                buf[..n].copy_from_slice(&data[skip..skip + n]);
                Ok(n)
            }
            Response::Err(e) => Err(io::Error::other(e.to_string())),
            other => Err(io::Error::other(format!(
                "unexpected helper response to ReadAt: {other:?}"
            ))),
        }
    }
}

impl Drop for PhysicalDeviceSource {
    fn drop(&mut self) {
        // Best-effort: if the helper is already gone there's nothing
        // meaningful to do with the error, and Drop can't propagate one.
        let _ = self.transport.request_on(
            self.connection,
            Request::CloseDevice {
                handle: self.handle,
            },
        );
    }
}

/// Extension point registered in `SourceProviderRegistry::with_defaults()`
/// (see `provider.rs`), backed by a `LazyHelperTransport` so its mere
/// presence in the registry never triggers elevation.
pub struct PhysicalDeviceProvider {
    transport: Arc<dyn HelperTransport>,
}

impl PhysicalDeviceProvider {
    pub fn new(transport: Arc<dyn HelperTransport>) -> Self {
        Self { transport }
    }
}

impl SourceProvider for PhysicalDeviceProvider {
    fn can_handle(&self, hint: &OpenHint) -> bool {
        matches!(hint, OpenHint::Device(_))
    }

    fn open(&self, hint: &OpenHint) -> Result<Box<dyn DataSource>, ForensicsError> {
        let OpenHint::Device(device_id) = hint else {
            return Err(ForensicsError::Unsupported(
                "PhysicalDeviceProvider received a non-device hint".into(),
            ));
        };
        match self.transport.request_tagged(Request::OpenDevice {
            device_id: device_id.clone(),
        })? {
            (Response::Opened { handle, info }, connection) => Ok(Box::new(
                PhysicalDeviceSource::new(handle, connection, *info, self.transport.clone()),
            )),
            (Response::Err(e), _) => Err(e.into()),
            (other, _) => Err(ForensicsError::Unsupported(format!(
                "unexpected helper response to OpenDevice: {other:?}"
            ))),
        }
    }

    fn kind(&self) -> BackendKind {
        BackendKind::PhysicalDevice
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensics_device_protocol::ProtocolError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    struct MockTransport {
        recorded: StdMutex<Vec<Request>>,
        device_bytes: Vec<u8>,
    }

    impl HelperTransport for MockTransport {
        fn request(&self, req: Request) -> Result<Response, ForensicsError> {
            self.recorded
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(req.clone());
            match req {
                Request::ReadAt { offset, length, .. } => {
                    let start = (offset as usize).min(self.device_bytes.len());
                    let end = (start + length as usize).min(self.device_bytes.len());
                    let slice = &self.device_bytes[start..end];
                    Ok(Response::Data {
                        bytes_read: slice.len() as u32,
                        data: slice.to_vec(),
                    })
                }
                Request::CloseDevice { .. } => Ok(Response::Closed),
                _ => Ok(Response::Err(ProtocolError::Unsupported)),
            }
        }
    }

    fn source_with(bytes: Vec<u8>, sector_size: u32) -> (Arc<MockTransport>, PhysicalDeviceSource) {
        let transport = Arc::new(MockTransport {
            recorded: StdMutex::new(Vec::new()),
            device_bytes: bytes.clone(),
        });
        let info = DeviceInfo {
            device_id: "/dev/mock0".into(),
            display_name: "Mock Device".into(),
            vendor: None,
            model: None,
            serial: None,
            bus_type: None,
            size_bytes: bytes.len() as u64,
            sector_size,
            is_removable: true,
            is_os_reserved: false,
            is_snapshot: false,
            kind: DeviceKind::Physical,
            parent_device_id: None,
            volume_uuid: None,
            filesystem_name: None,
            used_bytes: None,
            free_bytes: None,
        };
        let source = PhysicalDeviceSource::new(DeviceHandle(1), 0, info, transport.clone());
        (transport, source)
    }

    #[test]
    fn unaligned_read_expands_to_containing_sectors() {
        let (transport, source) = source_with((0..64u8).collect(), 16);
        let mut buf = [0u8; 4];
        let n = source.read_at(14, &mut buf).unwrap();
        assert_eq!(n, 4);
        assert_eq!(buf, [14, 15, 16, 17]);

        let recorded = transport.recorded.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(recorded.len(), 1);
        match &recorded[0] {
            Request::ReadAt { offset, length, .. } => {
                assert_eq!(*offset, 0, "aligned down to the containing sector");
                assert_eq!(*length, 32, "spans the two 16-byte sectors [0,32)");
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn aligned_read_is_not_over_requested() {
        let (transport, source) = source_with((0..64u8).collect(), 16);
        let mut buf = [0u8; 16];
        let n = source.read_at(16, &mut buf).unwrap();
        assert_eq!(n, 16);

        let recorded = transport.recorded.lock().unwrap_or_else(|p| p.into_inner());
        match &recorded[0] {
            Request::ReadAt { offset, length, .. } => {
                assert_eq!(*offset, 16);
                assert_eq!(*length, 16);
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn a_large_read_is_split_below_the_helper_limit() {
        let size = 20 * 1024 * 1024;
        let (transport, source) = source_with((0..size).map(|i| i as u8).collect(), 512);
        let mut buf = vec![0u8; size - 100];
        assert_eq!(source.read_at(100, &mut buf).unwrap(), size - 100);
        assert!(buf.iter().enumerate().all(|(i, &b)| b == (i + 100) as u8));
        for req in transport
            .recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            if let Request::ReadAt { length, .. } = req {
                assert!(*length <= forensics_device_protocol::MAX_READ_BYTES);
            }
        }
    }

    #[test]
    fn short_read_reported_at_end_of_device() {
        let (_transport, source) = source_with((0..10u8).collect(), 16);
        let mut buf = [0u8; 8];
        let n = source.read_at(4, &mut buf).unwrap();
        assert_eq!(n, 6, "device only has bytes [4,10)");
        assert_eq!(&buf[..6], &[4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn drop_sends_exactly_one_close_device() {
        let (transport, source) = source_with(vec![0; 16], 16);
        drop(source);
        let recorded = transport.recorded.lock().unwrap_or_else(|p| p.into_inner());
        let closes = recorded
            .iter()
            .filter(|r| matches!(r, Request::CloseDevice { .. }))
            .count();
        assert_eq!(closes, 1);
    }

    #[test]
    fn lazy_transport_connects_only_on_first_request() {
        let connect_count = Arc::new(AtomicUsize::new(0));
        let cc = connect_count.clone();
        let lazy = LazyHelperTransport::new(move || {
            cc.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(MockTransport {
                recorded: StdMutex::new(Vec::new()),
                device_bytes: vec![],
            }) as Arc<dyn HelperTransport>)
        });

        assert_eq!(
            connect_count.load(Ordering::SeqCst),
            0,
            "not connected at construction"
        );
        let _ = lazy.request(Request::Ping);
        assert_eq!(connect_count.load(Ordering::SeqCst), 1);
        let _ = lazy.request(Request::Ping);
        assert_eq!(
            connect_count.load(Ordering::SeqCst),
            1,
            "reused, not reconnected"
        );
    }

    /// Regression test: a helper process left running from before a
    /// version mismatch (e.g. rebuilt mid-session with a shared protocol
    /// struct change, or just crashed/killed) used to poison
    /// `LazyHelperTransport` for the rest of the app's lifetime -- once a
    /// transport-level failure happened on the cached connection, *every*
    /// later request kept reusing and re-failing against that same broken
    /// connection, with no way to recover short of restarting the whole
    /// app. A transport-level failure must evict the cache so the next
    /// request reconnects from scratch instead.
    struct FailingTransport;
    impl HelperTransport for FailingTransport {
        fn request(&self, _req: Request) -> Result<Response, ForensicsError> {
            Err(ForensicsError::HelperUnavailable("broken pipe".into()))
        }
    }

    #[test]
    fn transport_failure_evicts_the_cached_connection() {
        let connect_count = Arc::new(AtomicUsize::new(0));
        let cc = connect_count.clone();
        let lazy = LazyHelperTransport::new(move || {
            cc.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(FailingTransport) as Arc<dyn HelperTransport>)
        });

        // A connector that only ever produces a broken transport still
        // fails in the end, but each outer `request()` call now costs two
        // connect attempts, not one: the original plus the one transparent
        // retry (see `transient_broken_pipe_self_heals_within_one_request`
        // below for the case where the retry actually succeeds).
        assert!(lazy.request(Request::Ping).is_err());
        assert_eq!(connect_count.load(Ordering::SeqCst), 2);

        // Neither the original attempt's nor the retry's failure must
        // poison the cache forever -- the next call has to attempt fresh
        // reconnects too, not reuse a connection that already proved
        // itself broken.
        assert!(lazy.request(Request::Ping).is_err());
        assert_eq!(
            connect_count.load(Ordering::SeqCst),
            4,
            "reconnected (twice) after the previous request failed"
        );
    }

    /// The actual bug this retry fixes (§19 acquisition report): the
    /// helper process exits on its own after 60s idle with no device open
    /// (`forensics-device-helper::main`'s watchdog) -- not a crash, by
    /// design -- so the *first* send on the next call finds a cached
    /// connection whose peer already hung up (`EPIPE`/"broken pipe").
    /// Reconnecting (which redoes the `Hello` handshake) and resending the
    /// same request must recover without the caller ever seeing an error.
    #[test]
    fn transient_broken_pipe_self_heals_within_one_request() {
        let connect_count = Arc::new(AtomicUsize::new(0));
        let cc = connect_count.clone();
        let lazy = LazyHelperTransport::new(move || {
            let attempt = cc.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                // The stale, idle-timed-out connection: looks cached and
                // ready, but the peer is already gone.
                Ok(Arc::new(FailingTransport) as Arc<dyn HelperTransport>)
            } else {
                // A real reconnect: the helper was relaunched and is ready.
                Ok(Arc::new(MockTransport {
                    recorded: StdMutex::new(Vec::new()),
                    device_bytes: vec![],
                }) as Arc<dyn HelperTransport>)
            }
        });

        let result = lazy.request(Request::Ping);
        assert!(
            result.is_ok(),
            "the transparent retry should have recovered without surfacing an error"
        );
        assert_eq!(connect_count.load(Ordering::SeqCst), 2);
    }

    /// A helper started again numbers its handles from 1 again: a device
    /// opened on the first one is never read (nor closed) through the second,
    /// where its handle names another device -- refused instead, even by the
    /// transparent retry.
    #[test]
    fn a_handle_is_never_sent_to_a_helper_started_since() {
        /// One helper process: alive until killed, every request recorded.
        struct Helper {
            alive: std::sync::atomic::AtomicBool,
            seen: StdMutex<Vec<Request>>,
        }
        impl HelperTransport for Helper {
            fn request(&self, req: Request) -> Result<Response, ForensicsError> {
                if !self.alive.load(Ordering::SeqCst) {
                    return Err(ForensicsError::HelperUnavailable("broken pipe".into()));
                }
                self.seen.lock().unwrap().push(req.clone());
                Ok(match req {
                    Request::OpenDevice { device_id } => Response::Opened {
                        handle: DeviceHandle(1),
                        info: Box::new(DeviceInfo {
                            device_id,
                            display_name: "d".into(),
                            vendor: None,
                            model: None,
                            serial: None,
                            bus_type: None,
                            size_bytes: 4096,
                            sector_size: 512,
                            is_removable: false,
                            kind: DeviceKind::Physical,
                            parent_device_id: None,
                            is_os_reserved: false,
                            is_snapshot: false,
                            volume_uuid: None,
                            filesystem_name: None,
                            used_bytes: None,
                            free_bytes: None,
                        }),
                    },
                    Request::ReadAt { length, .. } => Response::Data {
                        bytes_read: length,
                        data: vec![0; length as usize],
                    },
                    _ => Response::Closed,
                })
            }
        }
        let helpers: Arc<StdMutex<Vec<Arc<Helper>>>> = Arc::default();
        let made = helpers.clone();
        let lazy = Arc::new(LazyHelperTransport::new(move || {
            let h = Arc::new(Helper {
                alive: true.into(),
                seen: StdMutex::new(Vec::new()),
            });
            made.lock().unwrap().push(h.clone());
            Ok(h as Arc<dyn HelperTransport>)
        }));
        let provider = PhysicalDeviceProvider::new(lazy.clone());
        let a = provider.open(&OpenHint::Device("/dev/a".into())).unwrap();
        let mut buf = [0u8; 512];
        assert!(a.read_at(0, &mut buf).is_ok());
        // The first helper dies; the next device opened starts a second one,
        // whose handle 1 is that device.
        helpers.lock().unwrap()[0]
            .alive
            .store(false, Ordering::SeqCst);
        assert!(a.read_at(0, &mut buf).is_err());
        let _b = provider.open(&OpenHint::Device("/dev/b".into())).unwrap();
        assert!(a.read_at(0, &mut buf).is_err(), "A's handle is not B's");
        drop(a);
        let second = helpers.lock().unwrap()[1].clone();
        let seen = second.seen.lock().unwrap();
        assert!(
            seen.iter().all(|r| matches!(r, Request::OpenDevice { .. })),
            "nothing of A reached the second helper: {seen:?}"
        );
    }

    /// A read past the end that the helper answers with nothing (an offset
    /// inside the last sector's tail, or beyond): no bytes, never a panic.
    #[test]
    fn a_read_past_the_end_gives_nothing() {
        let (_t, source) = source_with(vec![7u8; 1024], 512);
        let mut buf = [0u8; 16];
        assert_eq!(source.read_at(1025, &mut buf).unwrap(), 0);
        assert_eq!(source.read_at(4097, &mut buf).unwrap(), 0);
    }
}
