use zeroize::{ZeroizeOnDrop, Zeroizing};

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

    /// Adopt an existing byte buffer without copying; `zeroize` erases its
    /// full capacity on drop.
    pub(crate) fn from_vec(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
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
