//! `SIGTERM` in the controller: the start tokens are revoked before the process ends. PID 1
//! gives the controller 20 seconds before it kills it; the revocation keeps to 15 of them.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Time the revocation may take.
pub const TERM_BUDGET: Duration = Duration::from_secs(15);

static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Whether the controller was told to end.
pub fn requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}

/// Marks the end as requested (the signal handler, and tests).
pub fn request() {
    REQUESTED.store(true, Ordering::SeqCst);
}

extern "C" fn on_signal(_: libc::c_int) {
    // Only an atomic store: async-signal-safe.
    REQUESTED.store(true, Ordering::SeqCst);
}

/// Installs the handler for `SIGTERM` and `SIGINT` and starts the thread that acts on it:
/// it revokes the start tokens through `revoke` (given the deadline) and ends the process
/// with 0.
pub fn install(revoke: impl Fn(Instant) + Send + 'static) {
    // SAFETY: sigaction with a handler that only stores an atomic; the struct is zeroed and
    // its mask emptied before use.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
    std::thread::spawn(move || loop {
        if requested() {
            revoke(Instant::now() + TERM_BUDGET);
            std::process::exit(0);
        }
        std::thread::sleep(Duration::from_millis(100));
    });
}
