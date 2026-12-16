//! Helpers for the unit tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static N: AtomicU32 = AtomicU32::new(0);

/// A fresh, empty directory below /tmp (not TMPDIR: socket paths must stay short).
pub fn temp_dir(tag: &str) -> PathBuf {
    let d = std::path::Path::new("/tmp").join(format!(
        "controld-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
