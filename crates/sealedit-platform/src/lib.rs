//! Platform backends and startup capability injection for `sealedit`.

#![expect(
    unsafe_code,
    reason = "libc mlock, munlock and flock FFI calls are confined to sealedit-platform"
)]

pub mod filelock;
pub mod mlock;

pub use sealedit_core::memory::MemoryLocker;

use std::path::Path;

use sealedit_core::error::Result;
use sealedit_core::memory::MemoryLocker as MemoryLockerTrait;

use crate::filelock::FileLock;
use crate::mlock::MlockLocker;

/// Platform backends injected into the CLI at startup.
pub struct PlatformCapabilities {
    memory_locker: Box<dyn MemoryLockerTrait>,
}

impl PlatformCapabilities {
    /// Build the default capability set using the operating system backends.
    pub fn system() -> Self {
        Self::with_memory_locker(Box::new(MlockLocker::new()))
    }

    /// Build a capability set with a caller-supplied memory locker.
    pub fn with_memory_locker(memory_locker: Box<dyn MemoryLockerTrait>) -> Self {
        Self { memory_locker }
    }

    /// Borrow the injected memory locker.
    pub fn memory_locker(&self) -> &dyn MemoryLockerTrait {
        self.memory_locker.as_ref()
    }

    /// Try to acquire an exclusive non-blocking file lock using the platform
    /// file-lock backend.
    pub fn try_lock_file(&self, path: impl AsRef<Path>) -> Result<FileLock> {
        FileLock::try_acquire(path)
    }
}

impl Default for PlatformCapabilities {
    fn default() -> Self {
        Self::system()
    }
}

#[cfg(test)]
mod tests {
    use super::PlatformCapabilities;
    use sealedit_core::error::{Error, Result};
    use sealedit_core::memory::MemoryLocker;

    struct FailingLocker;

    impl MemoryLocker for FailingLocker {
        fn lock(&self, _bytes: &[u8]) -> Result<()> {
            Err(Error::MlockFailed)
        }

        fn unlock(&self, _bytes: &[u8]) -> Result<()> {
            Err(Error::MlockFailed)
        }
    }

    #[test]
    fn injected_memory_lock_failure_is_reported() {
        let capabilities = PlatformCapabilities::with_memory_locker(Box::new(FailingLocker));

        assert!(matches!(
            capabilities.memory_locker().lock(b"secret key material"),
            Err(Error::MlockFailed)
        ));
        assert!(matches!(
            capabilities.memory_locker().unlock(b"secret key material"),
            Err(Error::MlockFailed)
        ));
    }

    #[test]
    fn system_capabilities_provide_memory_locker() {
        let capabilities = PlatformCapabilities::system();
        let region = [0x5a_u8; 32];

        capabilities
            .memory_locker()
            .lock(&region)
            .expect("lock region");
        capabilities
            .memory_locker()
            .unlock(&region)
            .expect("unlock region");
    }
}
