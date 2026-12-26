//! The operating system's sandbox for the helpers that run C on hostile
//! files (`forensics-ocr-helper`, `forensics-media-helper`): switched on once
//! the engine is loaded, it leaves a process able to compute, read standard
//! input and write standard output -- and nothing else.

/// After this call the process can compute, read standard input and write
/// standard output -- and nothing else (no file to open, no socket, no
/// process to start). Irreversible.
#[cfg(target_os = "macos")]
pub fn lock_down() -> Result<(), String> {
    use std::ffi::{c_char, c_int, CStr, CString};
    extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(errorbuf: *mut c_char);
    }
    /// `kSBXProfilePureComputation`: every operating-system service denied.
    const PROFILE: &str = "pure-computation";
    const SANDBOX_NAMED: u64 = 0x0001;
    let profile = CString::new(PROFILE).map_err(|e| e.to_string())?;
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: `profile` is a valid C string; `error` is written by the call.
    let status = unsafe { sandbox_init(profile.as_ptr(), SANDBOX_NAMED, &mut error) };
    if status == 0 {
        return Ok(());
    }
    let message = if error.is_null() {
        "sandbox_init failed".to_string()
    } else {
        // SAFETY: `error` is a C string the call allocated.
        let m = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        unsafe { sandbox_free_error(error) };
        m
    };
    Err(message)
}

/// Linux: `no_new_privs`, then a seccomp-bpf filter that lets through the
/// calls computing needs -- memory, threads, time, standard input and output
/// -- and answers `ENOSYS` to everything else: no `open*`, no `socket`, no
/// `execve`, no `fork`. The filter is on every thread of the process.
/// `clone` is let through only to make a thread (`CLONE_THREAD` set): a new
/// process is refused like `fork`. `clone3` keeps its flags in memory, out of
/// a filter's reach, so it is refused -- with `ENOSYS`, the answer on which
/// the C library falls back to `clone` (every refusal answers `ENOSYS`: an
/// `EPERM` would make it give up creating the thread). Checked by
/// `tests/linux.rs` in a child process.
#[cfg(target_os = "linux")]
pub fn lock_down() -> Result<(), String> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };
    use std::collections::BTreeMap;

    // The calls Tesseract's recognition and Rust's runtime make once the data
    // is loaded and nothing is left to open (found with strace on the real
    // engine). A name present on one architecture only is in its own list.
    let mut allowed: Vec<i64> = vec![
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_lseek,
        libc::SYS_close,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_futex,
        libc::SYS_set_robust_list,
        libc::SYS_get_robust_list,
        libc::SYS_rseq,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_nanosleep,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_getrandom,
        libc::SYS_uname,
        libc::SYS_fstat,
        libc::SYS_fcntl,
        libc::SYS_ppoll,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    #[cfg(target_arch = "x86_64")]
    allowed.extend([libc::SYS_poll, libc::SYS_arch_prctl]);
    // The two ways of asking about a descriptor (standard input and output).
    allowed.extend([libc::SYS_newfstatat, libc::SYS_statx]);

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        allowed.into_iter().map(|n| (n, Vec::new())).collect();
    // Threads of the engine (OpenMP): `clone` with `CLONE_THREAD` (its first
    // argument holds the flags on every architecture here).
    let thread_only = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
        libc::CLONE_THREAD as u64,
    )
    .and_then(|c| SeccompRule::new(vec![c]))
    .map_err(|e| format!("seccomp: {e}"))?;
    rules.insert(libc::SYS_clone, vec![thread_only]);
    let rule = |conditions: Vec<(u8, SeccompCmpOp, u64)>| {
        conditions
            .into_iter()
            .map(|(arg, op, value)| SeccompCondition::new(arg, SeccompCmpArgLen::Qword, op, value))
            .collect::<Result<Vec<_>, _>>()
            .and_then(SeccompRule::new)
            .map_err(|e| format!("seccomp: {e}"))
    };
    // Signals to its own threads only (`tgkill(own pid, ...)`: a panic's
    // abort, the C library's thread cancellation) -- never another process.
    let own = std::process::id() as u64;
    rules.insert(
        libc::SYS_tgkill,
        vec![rule(vec![(0, SeccompCmpOp::Eq, own)])?],
    );
    // Its own limits only (`getrlimit` is `prlimit64(0, ...)`).
    rules.insert(
        libc::SYS_prlimit64,
        vec![rule(vec![(0, SeccompCmpOp::Eq, 0)])?],
    );
    // `ioctl` asks about its descriptors (is it a terminal?); never types
    // into a terminal it inherited (`TIOCSTI`) nor drives a console
    // (`TIOCLINUX`).
    #[allow(clippy::unnecessary_cast)] // `c_ulong` or `c_int` by architecture.
    rules.insert(
        libc::SYS_ioctl,
        vec![rule(vec![
            (1, SeccompCmpOp::Ne, libc::TIOCSTI as u64),
            (1, SeccompCmpOp::Ne, libc::TIOCLINUX as u64),
        ])?],
    );
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::ENOSYS as u32),
        SeccompAction::Allow,
        std::env::consts::ARCH
            .try_into()
            .map_err(|e| format!("seccomp: {e:?}"))?,
    )
    .map_err(|e| format!("seccomp: {e}"))?;
    let program: seccompiler::BpfProgram =
        filter.try_into().map_err(|e| format!("seccomp: {e}"))?;
    // SAFETY: prctl with these arguments only sets the no-new-privileges flag.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!("prctl: {}", std::io::Error::last_os_error()));
    }
    seccompiler::apply_filter_all_threads(&program).map_err(|e| format!("seccomp: {e}"))
}

/// Windows: the application created this process inside its sandbox (an
/// AppContainer without the network, in a job; see
/// `forensics_core::ocr::spawn`) -- nothing is left to switch on. It is
/// checked, so a helper started any other way does not pass for sandboxed:
/// the token must be an AppContainer's, and the user's own folder must refuse
/// to be listed.
#[cfg(windows)]
pub fn lock_down() -> Result<(), String> {
    use std::ffi::c_void;
    // Declared here rather than through the `windows` crate, whose error type
    // imports `oleaut32.dll` -- which loads `user32.dll` -- for nothing.
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token: *mut c_void,
            class: i32,
            info: *mut c_void,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_IS_APP_CONTAINER: i32 = 29;
    let mut token: *mut c_void = std::ptr::null_mut();
    let mut contained = 0u32;
    let mut size = 0u32;
    // SAFETY: plain Win32 calls on this process's own token; `contained` is
    // the 4-byte answer the class returns.
    let asked = unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 && {
            let ok = GetTokenInformation(
                token,
                TOKEN_IS_APP_CONTAINER,
                std::ptr::from_mut(&mut contained).cast(),
                4,
                &mut size,
            ) != 0;
            CloseHandle(token);
            ok
        }
    };
    if !asked {
        return Err(format!("token: {}", std::io::Error::last_os_error()));
    }
    if contained == 0 {
        return Err("the process is not in an AppContainer".into());
    }
    let Some(home) = std::env::var_os("USERPROFILE") else {
        return Ok(());
    };
    match std::fs::read_dir(home) {
        Ok(_) => Err("the user's folder can be read".into()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Err(e) => Err(format!("unexpected: {e}")),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn lock_down() -> Result<(), String> {
    Err("no sandbox is implemented for this operating system yet".into())
}
