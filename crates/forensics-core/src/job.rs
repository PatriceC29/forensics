use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Cooperative cancellation shared between a UI-triggered "cancel" action and
/// a background job's read loop. Deliberately not `tokio_util`'s token so
/// `forensics-core` stays usable outside an async runtime (tests, a future
/// CLI, a future WASM plugin host).
#[derive(Clone, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

thread_local! {
    static CURRENT: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) };
    static LEFT_OUT: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// What is said of one file at most: a base damaged everywhere repeats itself.
const MAX_LEFT_OUT: usize = 20;

/// Says that part of what this thread is reading was left out (a damaged page,
/// a log too large to apply, a limit reached). The reader goes on with the
/// rest; whoever has the file read ([`noting_left_out`]) says it was in part.
pub fn left_out(what: String) {
    LEFT_OUT.with_borrow_mut(|said| {
        if said.len() < MAX_LEFT_OUT && !said.contains(&what) {
            said.push(what);
        }
    });
}

/// Whether a reader that holds `n` of something may take another one, `max` at
/// most: when not, says that what follows was left out.
pub fn room(n: usize, max: usize, what: &str) -> bool {
    if n >= max {
        left_out(format!("{what}: only the first {max} were read"));
    }
    n < max
}

/// The first `max` of `all`; what follows is said to be left out.
pub fn first<T>(
    all: impl IntoIterator<Item = T>,
    max: usize,
    what: &'static str,
) -> impl Iterator<Item = T> {
    let counted = all.into_iter().enumerate();
    counted
        .take_while(move |(n, _)| room(*n, max, what))
        .map(|(_, one)| one)
}

/// Runs `f`: its result, and what it said it left out ([`left_out`]).
pub fn noting_left_out<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    let before = LEFT_OUT.take();
    let out = f();
    (out, LEFT_OUT.replace(before))
}

/// Runs `f` with `token` as this thread's current cancellation: long decoders
/// that sit behind a `DataSource` (an archive's stream, which has no way to be
/// handed a token) call [`check_cancelled`] between their reads.
pub fn with_cancel<R>(token: &CancellationToken, f: impl FnOnce() -> R) -> R {
    let previous = CURRENT.with(|c| c.replace(Some(token.clone())));
    let out = f();
    CURRENT.with(|c| *c.borrow_mut() = previous);
    out
}

/// This thread's current cancellation, to hand to a thread it starts.
pub fn current() -> Option<CancellationToken> {
    CURRENT.with(|c| c.borrow().clone())
}

/// [`with_cancel`] for a token that may be absent.
pub fn with_current<R>(token: Option<&CancellationToken>, f: impl FnOnce() -> R) -> R {
    match token {
        Some(t) => with_cancel(t, f),
        None => f(),
    }
}

/// `Err(Interrupted)` once the current thread's job (see [`with_cancel`]) was
/// cancelled; always `Ok` outside one.
pub fn check_cancelled() -> std::io::Result<()> {
    let cancelled = CURRENT.with(|c| c.borrow().as_ref().is_some_and(|t| t.is_cancelled()));
    if cancelled {
        Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "cancelled",
        ))
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_file_leaves_out_is_its_own() {
        left_out("before".into());
        let ((), said) = noting_left_out(|| {
            left_out("a page".into());
            left_out("a page".into());
            // One read inside another keeps its words to itself.
            assert_eq!(noting_left_out(|| left_out("inside".into())).1, ["inside"]);
            left_out("a log".into());
        });
        assert_eq!(said, ["a page", "a log"]);
        assert_eq!(LEFT_OUT.take(), ["before"]);
        let many = noting_left_out(|| (0..1000).for_each(|i| left_out(i.to_string()))).1;
        assert_eq!(many.len(), MAX_LEFT_OUT);
    }
}
