//! The passwords the case knows, for what needs one (a PDF's user password;
//! the passphrase of an encrypted APFS volume, `apfs::keybag`; a mail profile's
//! OpenPGP keys, for the ones typed for the session only; protected archives
//! and Office files). The
//! application publishes them whenever the case's secrets change
//! (`case::secrets`) and when a case opens or closes: the engines that decrypt
//! a document -- reached through the viewer, the treatments and the
//! thumbnails alike -- read them here rather than being handed a list by every
//! caller. One case is open at a time, so one list is enough.

use std::sync::{PoisonError, RwLock};

static KNOWN: RwLock<Vec<String>> = RwLock::new(Vec::new());
/// Passwords the user typed for this session only (not kept in the case): they
/// survive the case's list being published again, and go when the case closes.
static SESSION: RwLock<Vec<String>> = RwLock::new(Vec::new());

/// Replaces the case's list (the session's own passwords stay).
pub fn set(passwords: Vec<String>) {
    *KNOWN.write().unwrap_or_else(PoisonError::into_inner) = passwords;
}

/// Adds a password for this session only.
pub fn add_session(password: String) {
    let mut session = SESSION.write().unwrap_or_else(PoisonError::into_inner);
    if !session.contains(&password) {
        session.push(password);
    }
}

/// The passwords the case keeps (the trousseau's, not the session-only ones):
/// the list that may be written back into the case in the clear. A reader that
/// *persists* a confirmed password (the Windows accounts' `account_password`)
/// matches against these, never [`session`], so a secret typed "for this
/// session only" never lands in the case.
pub fn kept() -> Vec<String> {
    KNOWN.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// The passwords typed for this session only (a mail profile's OpenPGP
/// passphrases read the case's own secrets from the trousseau, and these).
pub fn session() -> Vec<String> {
    SESSION
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Forgets the session's passwords (the case closed).
pub fn clear_session() {
    SESSION
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

/// The passwords to try after the empty one: the case's, then the session's.
pub fn get() -> Vec<String> {
    let mut all = KNOWN.read().unwrap_or_else(PoisonError::into_inner).clone();
    for p in SESSION
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
    {
        if !all.contains(p) {
            all.push(p.clone());
        }
    }
    all
}

/// Every password to try, in order: the empty one, then [`get`]'s.
pub fn candidates() -> Vec<String> {
    let mut out = vec![String::new()];
    for p in get() {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// The tests that write the list take this first: they run in parallel, and each
/// one expects the list it set (a reader of the empty list takes it too).
#[cfg(test)]
pub(crate) fn test_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_for_the_session_outlives_the_case_list_being_published_again() {
        let _guard = test_guard();
        set(vec!["kept".into()]);
        add_session("typed".into());
        add_session("typed".into());
        // The trousseau changed: the case's list is published again.
        set(vec!["kept".into(), "new".into()]);
        assert_eq!(get(), ["kept", "new", "typed"]);
        clear_session();
        assert_eq!(get(), ["kept", "new"]);
        set(Vec::new());
    }
}
