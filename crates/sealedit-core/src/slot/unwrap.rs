//! Generic root-key unwrapping entry point.

use crate::error::{Error, Result};
use crate::secret::SecretBytes;
use crate::slot::Slot;

/// Unwrap `wrapped_root_key` through `slot`, enforcing its expected length
/// before any key derivation or decryption.
pub fn unwrap_root_key<S: Slot + ?Sized>(
    slot: &S,
    wrapped_len: usize,
    wrapped_root_key: &[u8],
) -> Result<SecretBytes<32>> {
    let expected_len = slot.wrapped_len();
    if wrapped_len != expected_len {
        return Err(Error::InvalidWrappedLen(wrapped_len));
    }
    if wrapped_root_key.len() != expected_len {
        return Err(Error::InvalidWrappedLen(wrapped_root_key.len()));
    }
    slot.unwrap_root_key(wrapped_root_key)
}
