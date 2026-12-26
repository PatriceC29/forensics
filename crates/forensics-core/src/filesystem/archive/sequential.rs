//! One forward pass shared by every read of an archive whose entries can
//! only be decoded in order (a RAR's extraction, a 7z solid block): reading
//! entry `k` must decode every entry before it. Reading each entry from a
//! fresh pass made reading them all quadratic -- hashing the contents of a
//! 1 GB RAR never ended. Here a decoder thread (a **cursor**) stays parked
//! between entries; a request for a later entry continues from where it
//! stopped. Requests in order -- what a treatment makes, files sorted by
//! address -- cost one pass in all.
//!
//! The producer calls [`Cursor::next_entry`] at the start of each entry: it
//! says whether to skip it, stream it to the waiting reader, or stop. A
//! reader that goes away mid-entry is no error: the rest of the entry is
//! decoded and discarded (the next one is behind it anyway). A request may
//! queue behind the entry being streamed; if that entry's reader then
//! stops reading (a preview kept open), it loses its stream after
//! [`STALL`] rather than blocking the pass. A cursor idle for [`IDLE`] ends
//! its thread, freeing its decoder.

use std::io::{self, Read, Write};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::channel_reader;

/// Cursors kept per decoder.
const MAX_CURSORS: usize = 4;
/// How long a parked cursor waits for a request before ending.
const IDLE: Duration = Duration::from_secs(30);
/// How long a reader may leave its entry's stream full while another read
/// waits for the same cursor.
const STALL: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(2);

type Chunk = io::Result<Vec<u8>>;

/// What the producer does with the entry it is about to decode.
pub(crate) enum Next {
    /// Not wanted: decode it into nothing.
    Skip,
    /// Stream it into this writer.
    Write(EntryWriter),
    /// No one is waiting any more: end the pass.
    Stop,
}

struct State {
    /// The entry the producer is at (or about to start).
    next: usize,
    /// A reader waiting for entry `.0`.
    request: Option<(usize, SyncSender<Chunk>)>,
    /// Parked in `next_entry`, waiting for a request.
    waiting: bool,
    closed: bool,
}

/// One decoder thread's position; see the module doc.
pub(crate) struct Cursor {
    state: Mutex<State>,
    wake: Condvar,
}

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Cursor {
    /// Called by the producer at the start of entry `i` (`0, 1, 2...`).
    pub(crate) fn next_entry(self: &Arc<Self>, i: usize) -> Next {
        let mut s = lock(&self.state);
        s.next = i;
        loop {
            if s.closed {
                return Next::Stop;
            }
            match s.request.take() {
                Some((k, tx)) if k == i => {
                    s.next = i + 1;
                    return Next::Write(EntryWriter {
                        tx: Some(tx),
                        cursor: Arc::clone(self),
                    });
                }
                Some((k, tx)) if k > i => {
                    s.request = Some((k, tx));
                    s.next = i + 1;
                    return Next::Skip;
                }
                // Never queued behind its position; answered rather than lost.
                Some((_, tx)) => {
                    let _ = tx.send(Err(io::Error::other("archive entry already passed")));
                }
                None => {
                    s.waiting = true;
                    let (guard, timeout) = self
                        .wake
                        .wait_timeout(s, IDLE)
                        .unwrap_or_else(|p| p.into_inner());
                    s = guard;
                    s.waiting = false;
                    if timeout.timed_out() && s.request.is_none() {
                        s.closed = true;
                        return Next::Stop;
                    }
                }
            }
        }
    }

    /// The pass is over (archive end, or a decoding error): a reader still
    /// waiting gets `error`.
    pub(crate) fn finish(&self, error: Option<io::Error>) {
        let mut s = lock(&self.state);
        s.closed = true;
        if let Some((_, tx)) = s.request.take() {
            let _ = tx.send(Err(
                error.unwrap_or_else(|| io::Error::other("archive entry not found"))
            ));
        }
    }

    /// Queues `k` on this cursor if it hasn't passed it and nothing else is
    /// queued: taken as soon as it is parked, or once its current entry ends.
    fn take(&self, k: usize, tx: SyncSender<Chunk>) -> Result<(), SyncSender<Chunk>> {
        let mut s = lock(&self.state);
        if s.closed || s.request.is_some() || s.next > k {
            return Err(tx);
        }
        s.request = Some((k, tx));
        self.wake.notify_all();
        Ok(())
    }

    /// Ends a parked cursor (evicted): only when nothing is waiting on it.
    fn close_if_idle(&self) -> bool {
        let mut s = lock(&self.state);
        if s.waiting && s.request.is_none() {
            s.closed = true;
            self.wake.notify_all();
            true
        } else {
            false
        }
    }

    fn position(&self) -> Option<usize> {
        let s = lock(&self.state);
        (!s.closed).then_some(s.next)
    }
}

/// The current entry's bytes to its reader; once the reader is gone (or
/// stalls while another read waits, [`STALL`]), they are dropped -- the
/// pass goes on to the next entry.
pub(crate) struct EntryWriter {
    tx: Option<SyncSender<Chunk>>,
    cursor: Arc<Cursor>,
}

impl Write for EntryWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(tx) = &self.tx else {
            return Ok(buf.len());
        };
        let mut chunk = Ok(buf.to_vec());
        let mut pause = Duration::from_micros(50);
        let mut queued_since: Option<Instant> = None;
        loop {
            match tx.try_send(chunk) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => {
                    self.tx = None;
                    break;
                }
                Err(TrySendError::Full(back)) => {
                    // ponytail: polls a full channel with a short backoff (no
                    // timed send in std); a condvar-backed channel if this
                    // ever shows up in a profile.
                    if lock(&self.cursor.state).request.is_some() {
                        let since = *queued_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= STALL {
                            self.tx = None;
                            break;
                        }
                    }
                    std::thread::sleep(pause);
                    pause = (pause * 2).min(POLL);
                    chunk = back;
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The cursors of one sequential decoder. `spawn` starts a producer thread
/// driving the given cursor from entry 0.
pub(crate) struct Sequential {
    spawn: Box<dyn Fn(Arc<Cursor>) + Send + Sync>,
    cursors: Mutex<Vec<Arc<Cursor>>>,
}

impl Sequential {
    pub(crate) fn new(spawn: impl Fn(Arc<Cursor>) + Send + Sync + 'static) -> Self {
        Self {
            spawn: Box::new(spawn),
            cursors: Mutex::new(Vec::new()),
        }
    }

    /// Entry `k`, decoded: by the parked cursor furthest along without
    /// having passed it, else by a new pass from the start.
    pub(crate) fn reader(&self, k: usize) -> Box<dyn Read + Send> {
        let (tx, reader) = channel_reader();
        let mut cursors = self.cursors.lock().unwrap_or_else(|p| p.into_inner());
        cursors.retain(|c| c.position().is_some());
        let mut order: Vec<&Arc<Cursor>> = cursors.iter().collect();
        order.sort_by_key(|c| std::cmp::Reverse(c.position()));
        let mut tx = Some(tx);
        for c in order {
            match c.take(k, tx.take().expect("set")) {
                Ok(()) => return reader,
                Err(back) => tx = Some(back),
            }
        }
        let cursor = Arc::new(Cursor {
            state: Mutex::new(State {
                next: 0,
                request: Some((k, tx.take().expect("set"))),
                waiting: false,
                closed: false,
            }),
            wake: Condvar::new(),
        });
        if cursors.len() >= MAX_CURSORS {
            // Make room by ending the least advanced idle one, if any; a
            // busy cursor is never cut off from its reader.
            if let Some(i) = (0..cursors.len())
                .filter(|&i| {
                    let s = lock(&cursors[i].state);
                    s.waiting && s.request.is_none()
                })
                .min_by_key(|&i| cursors[i].position())
            {
                if cursors[i].close_if_idle() {
                    cursors.remove(i);
                }
            }
        }
        if cursors.len() < MAX_CURSORS {
            cursors.push(Arc::clone(&cursor));
        }
        (self.spawn)(cursor);
        reader
    }
}

impl Drop for Sequential {
    /// Parked cursors end now rather than at their idle timeout.
    fn drop(&mut self) {
        for c in self
            .cursors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            c.close_if_idle();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A fake archive of `n` entries, entry `i` being `i` repeated 1000
    /// times; counts how many passes were started.
    fn fake(n: usize, passes: Arc<AtomicUsize>) -> Sequential {
        Sequential::new(move |cursor| {
            passes.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                for i in 0..n {
                    match cursor.next_entry(i) {
                        Next::Stop => return,
                        Next::Skip => {}
                        Next::Write(mut w) => {
                            w.write_all(&[i as u8; 1000]).unwrap();
                        }
                    }
                }
                cursor.finish(None);
            });
        })
    }

    fn read_all(mut r: Box<dyn Read + Send>, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        r.read_exact(&mut out).unwrap();
        out
    }

    #[test]
    fn in_order_reads_share_one_pass() {
        let passes = Arc::new(AtomicUsize::new(0));
        let seq = fake(50, Arc::clone(&passes));
        for k in 0..50 {
            assert_eq!(read_all(seq.reader(k), 1000), vec![k as u8; 1000]);
        }
        assert_eq!(passes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_reader_that_stops_early_does_not_end_the_pass() {
        let passes = Arc::new(AtomicUsize::new(0));
        let seq = fake(10, Arc::clone(&passes));
        // Only the first bytes (what type identification reads), then gone.
        assert_eq!(read_all(seq.reader(2), 10), vec![2u8; 10]);
        assert_eq!(read_all(seq.reader(7), 1000), vec![7u8; 1000]);
        assert_eq!(passes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn going_back_starts_a_new_pass_and_a_missing_entry_errors() {
        let passes = Arc::new(AtomicUsize::new(0));
        let seq = fake(10, Arc::clone(&passes));
        assert_eq!(read_all(seq.reader(5), 1000), vec![5u8; 1000]);
        assert_eq!(read_all(seq.reader(1), 1000), vec![1u8; 1000]);
        assert_eq!(passes.load(Ordering::SeqCst), 2);
        let mut buf = [0u8; 1];
        assert!(seq.reader(99).read(&mut buf).is_err());
    }
}
