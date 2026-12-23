//! Slot trait for complete keystore slot schemes.

use crate::error::Result;
use crate::secret::SecretBuf;

/// One complete keystore slot scheme from its encoded slot bytes and
/// credentials to an unwrapped key of `key_len()` bytes.
///
/// Implementations own the whole process for their slot kind. For the v1
/// Argon2 password slot that is `Argon2id -> PK -> HKDF wrap_key ->
/// XChaCha20-Poly1305 -> SecretBuf`. Future RSA/ECC/KEM slots implement this
/// same trait in their own files.
pub trait Slot {
    /// Slot wrapping algorithm id byte stored in the slot and bound into AAD.
    const ALGO_ID: u8;

    /// Canonical encoded slot length in bytes for this slot scheme.
    const SLOT_LEN: usize;

    /// Length of the unwrapped secret key in bytes.
    const KEY_LEN: usize;

    /// Expected byte length of the wrapped key encoding.
    const WRAPPED_LEN: usize;

    /// Slot wrapping algorithm id for this slot.
    fn algo_id(&self) -> u8 {
        Self::ALGO_ID
    }

    /// Canonical encoded slot length in bytes for this slot.
    fn slot_len(&self) -> usize {
        Self::SLOT_LEN
    }

    /// Length of the unwrapped secret key in bytes for this slot.
    fn key_len(&self) -> usize {
        Self::KEY_LEN
    }

    /// Expected byte length of the wrapped key encoding for this slot.
    fn wrapped_len(&self) -> usize {
        Self::WRAPPED_LEN
    }

    /// Parse and validate a slot from its canonical encoding.
    fn from_bytes(bytes: &[u8]) -> Result<Self>
    where
        Self: Sized;

    /// Encode the slot to its canonical representation.
    fn to_bytes(&self) -> Vec<u8>;

    /// Unwrap the secret key using the caller-supplied credential bytes.
    ///
    /// The returned buffer is `key_len()` bytes long and erased when dropped.
    fn unwrap(&self, key: SecretBuf) -> Result<SecretBuf>;
}
