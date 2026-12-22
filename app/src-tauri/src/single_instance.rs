//! Linux: only one Veil per user session. A second start (the menu entry while Veil sits in the tray, or a
//! desktop without a tray) asks the running one to show its window and exits, instead of adding a second
//! icon that fights over the system proxy. macOS does this by itself; Windows has its own version in `main`.

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const NAME: &str = "dev.veil.app";
const SHOW: &[u8] = b"show\n";
/// How long a start waits for a copy that is about to exit (the restart after an update).
const WAIT: Duration = Duration::from_secs(3);

/// The lock of this process, held until it exits or [`release`] is called.
static LOCK: Mutex<Option<File>> = Mutex::new(None);

/// This process is the only one. The listener takes the requests of later starts; None when it could not
/// be made, which only means that a later start cannot raise the window.
pub struct Claim(pub Option<UnixListener>);

/// Claims the session for this process. None: another Veil runs; with `show` it was asked to show its window.
/// Without a private folder for the lock the check is skipped: two windows are better than none.
pub fn claim(show: bool) -> Option<Claim> {
    let Some(dir) = runtime_dir() else {
        return Some(Claim(None));
    };
    match claim_in(&dir, show, WAIT) {
        Ok(Some((lock, claim))) => {
            *LOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock);
            Some(claim)
        }
        Ok(None) => None,
        Err(_) => Some(Claim(None)),
    }
}

/// Lets go of the lock, so that the copy that replaces this one can take it at once.
pub fn release() {
    LOCK.lock().unwrap_or_else(|e| e.into_inner()).take();
}

/// Calls `show` for every later start of Veil. Ends with the process.
pub fn listen(listener: UnixListener, show: impl Fn() + Send + 'static) {
    let spawned = std::thread::Builder::new().name("single-instance".into()).spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
            let mut asked = [0u8; SHOW.len()];
            if conn.read_exact(&mut asked).is_ok() && asked == SHOW {
                show();
            }
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("single instance thread: {e}");
    }
}

/// The user's own runtime folder (`/run/user/<uid>`): private, and emptied at logout.
fn runtime_dir() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty())?);
    dir.is_dir().then_some(dir)
}

fn claim_in(dir: &Path, show: bool, wait: Duration) -> std::io::Result<Option<(File, Claim)>> {
    let socket = dir.join(format!("{NAME}.sock"));
    let lock = File::options().create(true).truncate(false).write(true).open(dir.join(format!("{NAME}.lock")))?;
    let deadline = Instant::now() + wait;
    loop {
        match lock.try_lock() {
            Ok(()) => {
                // A socket that is still there belonged to a copy that is gone.
                let _ = std::fs::remove_file(&socket);
                return Ok(Some((lock, Claim(UnixListener::bind(&socket).ok()))));
            }
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
        // Someone holds the lock: running, just starting (no socket yet), or about to exit.
        if let Ok(mut conn) = UnixStream::connect(&socket) {
            let told = !show || conn.write_all(SHOW).is_ok();
            if told {
                return Ok(None);
            }
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("veil-si-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_second_start_raises_the_first_and_leaves() {
        let d = dir("raise");
        let (_lock, first) = claim_in(&d, true, Duration::ZERO).unwrap().expect("the first start");
        let (tx, rx) = std::sync::mpsc::channel();
        listen(first.0.expect("a listener"), move || tx.send(()).unwrap());
        assert!(claim_in(&d, true, WAIT).unwrap().is_none());
        rx.recv_timeout(Duration::from_secs(5)).expect("asked to show the window");
        // Started hidden (at login): the running copy keeps its window as it is.
        assert!(claim_in(&d, false, WAIT).unwrap().is_none());
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_crashed_copy_leaves_nothing_in_the_way() {
        let d = dir("stale");
        let first = claim_in(&d, true, Duration::ZERO).unwrap().expect("the first start");
        // The lock goes with the process; its socket file stays behind.
        drop(first);
        assert!(d.join("dev.veil.app.sock").exists());
        assert!(claim_in(&d, true, Duration::ZERO).unwrap().is_some_and(|(_, c)| c.0.is_some()));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_restart_waits_for_the_old_copy() {
        let d = dir("restart");
        // The old copy has closed its socket already and lets go of the lock a moment later.
        let (lock, old) = claim_in(&d, true, Duration::ZERO).unwrap().expect("the old copy");
        drop(old);
        let _ = std::fs::remove_file(d.join("dev.veil.app.sock"));
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(lock);
        });
        assert!(claim_in(&d, true, WAIT).unwrap().is_some());
        t.join().unwrap();
        std::fs::remove_dir_all(d).unwrap();
    }
}
