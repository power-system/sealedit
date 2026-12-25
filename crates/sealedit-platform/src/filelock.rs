//! Advisory exclusive file-lock backend using `flock(2)`.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::Path;

use sealedit_core::error::{Error, Result};

/// Exclusive non-blocking advisory lock held by an open file descriptor.
///
/// Dropping the guard closes the descriptor and releases the lock.
pub struct FileLock {
    file: File,
}

impl FileLock {
    /// Open or create `path` and try to acquire an exclusive non-blocking lock.
    ///
    /// Contention is reported as [`Error::FileLocked`]; other operating-system
    /// failures are returned as [`Error::Io`].
    pub fn try_acquire(path: impl AsRef<Path>) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;

        // SAFETY: `file` owns a live descriptor for the duration of the call,
        // and `flock` only manipulates the advisory lock on that descriptor.
        let status = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if status == 0 {
            return Ok(Self { file });
        }

        let error = std::io::Error::last_os_error();
        let code = error.raw_os_error();
        if code == Some(libc::EWOULDBLOCK) || code == Some(libc::EAGAIN) {
            Err(Error::FileLocked)
        } else {
            Err(Error::Io(error))
        }
    }

    /// Explicitly release the lock, reporting any operating-system failure.
    pub fn unlock(self) -> Result<()> {
        // SAFETY: `self.file` owns a live descriptor and `LOCK_UN` only
        // releases the advisory lock held by that descriptor.
        let status = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        if status == 0 {
            Ok(())
        } else {
            Err(Error::Io(std::io::Error::last_os_error()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FileLock;
    use sealedit_core::error::Error;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_path(label: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "sealedit-filelock-{}-{}-{}",
            std::process::id(),
            id,
            label
        ))
    }

    #[test]
    fn second_acquire_reports_file_locked() {
        let path = temp_path("contention");
        let first = FileLock::try_acquire(&path).expect("first lock");

        let err = match FileLock::try_acquire(&path) {
            Ok(_) => panic!("second acquire must fail while the first guard is held"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::FileLocked),
            "unexpected contention error: {err:?}"
        );

        drop(first);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn drop_releases_lock_and_next_acquire_succeeds() {
        let path = temp_path("drop");
        {
            let first = FileLock::try_acquire(&path).expect("first lock");
            assert!(FileLock::try_acquire(&path).is_err());
            drop(first);
        }

        let next = FileLock::try_acquire(&path).expect("lock after dropping guard");
        drop(next);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn explicit_unlock_reports_success_and_releases_lock() {
        let path = temp_path("unlock");
        let first = FileLock::try_acquire(&path).expect("first lock");
        first.unlock().expect("explicit unlock");

        let next = FileLock::try_acquire(&path).expect("lock after explicit unlock");
        drop(next);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_failure_is_reported_as_io_error() {
        let path = temp_path("missing-parent").join("lockfile");

        let err = match FileLock::try_acquire(&path) {
            Ok(_) => panic!("missing parent directory must fail"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::Io(_)),
            "unexpected open error: {err:?}"
        );
    }
}
