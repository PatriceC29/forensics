//! The Linux sandbox, switched on in a child process (it cannot be undone):
//! threads still start, nothing opens, no process starts.
#![cfg(target_os = "linux")]

#[test]
fn the_sandbox_lets_threads_start_and_nothing_else() {
    // SAFETY: the child only calls async-signal-safe-enough code before
    // `_exit` (a test process; nothing else runs in it meanwhile).
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        let code = (|| -> i32 {
            if forensics_sandbox::lock_down().is_err() {
                return 10;
            }
            // A thread (pthread_create: clone3, refused with ENOSYS, then clone).
            match std::thread::spawn(|| 6 * 7).join() {
                Ok(42) => {}
                _ => return 11,
            }
            if std::fs::File::open("/etc/hostname").is_ok() {
                return 12;
            }
            // A process: refused.
            if unsafe { libc::fork() } >= 0 {
                return 13;
            }
            if std::net::TcpStream::connect("127.0.0.1:9").is_ok() {
                return 14;
            }
            // Its own limits: read; another process's: refused.
            let parent = unsafe { libc::getppid() };
            let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
            if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
                return 15;
            }
            let other = unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    parent,
                    libc::RLIMIT_NOFILE,
                    0usize,
                    &mut limit,
                )
            };
            if other == 0 {
                return 16;
            }
            // A signal to another process's thread (0: only checks it may).
            if unsafe { libc::syscall(libc::SYS_tgkill, parent, parent, 0) } == 0 {
                return 17;
            }
            // Typing into a terminal: refused (on any descriptor).
            let c = 0u8;
            if unsafe { libc::ioctl(0, libc::TIOCSTI, &c) } == 0 {
                return 18;
            }
            0
        })();
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status), "child status {status}");
    assert_eq!(libc::WEXITSTATUS(status), 0, "see the codes in the child");
}
