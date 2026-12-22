#![forbid(unsafe_code)]

use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 32-byte derived key: `PK`, `wrap_key`, `RootKey` / `NodeKey`.
/// Erasure is delegated to `Zeroizing`; the S10.1 `mlock` hook attaches via
/// `as_bytes()` with no platform dependency in core.
pub struct SecretBytes32(Zeroizing<[u8; 32]>);

impl SecretBytes32 {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ZeroizeOnDrop for SecretBytes32 {}

/// Fixed-capacity secret buffer.
///
/// `zeroize` 1.9.x erases the full `Vec` capacity (including spare capacity)
/// on drop, but cannot erase an older buffer left behind by a prior realloc.
/// Allocate once at the final size and never grow.
pub struct SecretBuf(Zeroizing<Vec<u8>>);

#[derive(Debug)]
pub struct CapacityExceeded;

impl SecretBuf {
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Append inside the reserved capacity. Returns `Err` rather than reallocating.
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), CapacityExceeded> {
        let cap = self.0.capacity();
        if self.0.len().saturating_add(bytes.len()) > cap {
            return Err(CapacityExceeded);
        }
        self.0.extend_from_slice(bytes);
        assert_eq!(self.0.capacity(), cap, "SecretBuf reallocated");
        Ok(())
    }
}

impl ZeroizeOnDrop for SecretBuf {}

/// Erase a 16-byte seed from `types.rs` without leaking `zeroize()` calls
/// outside this module.
pub(crate) fn wipe_seed(seed: &mut [u8; 16]) {
    seed.zeroize();
}

/// Password read from the prompt. Deliberately implements neither `Clone`,
/// `Display`, `Deref`, `AsRef`, `Serialize` nor `Deserialize`.
pub struct Password(Box<str>);

impl Password {
    /// Consume the `String`; `into_boxed_str` performs no byte copy.
    pub fn new(s: String) -> Self {
        Self(s.into_boxed_str())
    }

    /// Scope-based access: the `&str` cannot outlive the closure.
    pub fn with_password<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        f(&self.0)
    }
}

impl Zeroize for Password {
    fn zeroize(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Password {}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password([REDACTED])")
    }
}
