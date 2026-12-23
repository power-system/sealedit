use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Fixed-size secret byte array.
/// Erasure is delegated to `Zeroizing`; the S10.1 `mlock` hook attaches via
/// `as_bytes()` with no platform dependency in core.
pub struct SecretBytes<const U: usize>(Zeroizing<[u8; U]>);

impl<const U: usize> SecretBytes<U> {
    pub fn new(bytes: [u8; U]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Create a zeroized buffer for in-place derivation.
    pub(crate) fn zeroed() -> Self {
        Self(Zeroizing::new([0u8; U]))
    }

    /// Mutable view for in-place derivation into the `Zeroizing` buffer.
    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; U] {
        &mut self.0
    }

    pub fn as_bytes(&self) -> &[u8; U] {
        &self.0
    }
}

impl<const U: usize> ZeroizeOnDrop for SecretBytes<U> {}
