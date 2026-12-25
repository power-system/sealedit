//! `mlock`/`munlock` memory-locking backend.

use sealedit_core::error::{Error, Result};
use sealedit_core::memory::MemoryLocker;

/// Operating-system memory locker backed by `mlock` and `munlock`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MlockLocker;

impl MlockLocker {
    /// Create the system memory-locking backend.
    pub const fn new() -> Self {
        Self
    }
}

impl MemoryLocker for MlockLocker {
    fn lock(&self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        // SAFETY: `bytes` is a valid slice covering `bytes.len()` readable
        // bytes, and `mlock` only pins pages covering that range.
        let status = unsafe { libc::mlock(bytes.as_ptr().cast(), bytes.len()) };
        map_mlock_status(status)
    }

    fn unlock(&self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        // SAFETY: `bytes` is a valid slice covering `bytes.len()` bytes that
        // was previously passed to `lock`, and `munlock` only unlocks pages
        // covering that range.
        let status = unsafe { libc::munlock(bytes.as_ptr().cast(), bytes.len()) };
        map_mlock_status(status)
    }
}

fn map_mlock_status(status: libc::c_int) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::MlockFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::{MlockLocker, map_mlock_status};
    use sealedit_core::error::Error;
    use sealedit_core::memory::MemoryLocker;

    #[test]
    fn lock_and_unlock_small_region_succeeds() {
        let locker = MlockLocker::new();
        let region = [0x5a_u8; 32];

        locker.lock(&region).expect("mlock small region");
        locker.unlock(&region).expect("munlock small region");
    }

    #[test]
    fn empty_region_is_a_noop() {
        let locker = MlockLocker::new();

        locker.lock(&[]).expect("empty lock");
        locker.unlock(&[]).expect("empty unlock");
    }

    #[test]
    fn nonzero_mlock_status_maps_to_reported_failure() {
        assert!(map_mlock_status(0).is_ok());
        assert!(matches!(map_mlock_status(-1), Err(Error::MlockFailed)));
    }
}
