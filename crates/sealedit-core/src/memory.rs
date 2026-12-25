//! Platform memory-protection capabilities.
//!
//! `sealedit-core` defines the trait; `sealedit-platform` implements it and the
//! CLI injects the implementation at startup. Failures must be reported to the
//! caller rather than silently ignored.

use crate::error::Result;

/// Locks and unlocks process memory pages.
///
/// The trait is object safe so the CLI can inject a backend at startup without
/// depending on a platform crate directly.
pub trait MemoryLocker: Send + Sync {
    /// Pin `bytes` in physical memory so the pages cannot be swapped out.
    fn lock(&self, bytes: &[u8]) -> Result<()>;

    /// Release a lock previously acquired on `bytes`.
    fn unlock(&self, bytes: &[u8]) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::MemoryLocker;
    use crate::error::{Error, Result};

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
    fn lock_failure_is_returned_to_the_caller() {
        let locker = FailingLocker;
        assert!(matches!(locker.lock(&[0x11; 32]), Err(Error::MlockFailed)));
        assert!(matches!(
            locker.unlock(&[0x11; 32]),
            Err(Error::MlockFailed)
        ));
    }

    #[test]
    fn trait_is_object_safe_for_startup_injection() {
        let lockers: Vec<Box<dyn MemoryLocker>> = vec![Box::new(FailingLocker)];
        assert!(matches!(
            lockers[0].lock(&[0x22; 16]),
            Err(Error::MlockFailed)
        ));
    }
}
