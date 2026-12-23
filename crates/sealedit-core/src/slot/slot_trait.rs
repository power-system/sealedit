//! Slot trait for complete keystore slot schemes.

use crate::error::Result;
use crate::secret::SecretBuf;

/// One complete keystore slot scheme from its encoded slot bytes and
/// credentials to `SecretBytes<Self::KEY_LEN>`.
///
/// Implementations own the whole process for their slot kind. For the v1
/// Argon2 password slot that is `Argon2id -> PK -> HKDF wrap_key ->
/// XChaCha20-Poly1305 -> SecretBytes<32>`. Future RSA/ECC/KEM slots implement
/// this same trait in their own files.
pub trait Slot {
    /// Slot wrapping algorithm id byte stored in the slot and bound into AAD.
    const ALGO_ID: u8;

    /// Canonical encoded slot length in bytes for this slot scheme.
    const SLOT_LEN: usize;

    /// Length of the unwrapped secret key in bytes.
    const KEY_LEN: usize;

    /// Expected byte length of the wrapped key encoding.
    const WRAPPED_LEN: usize;

    /// Canonical fixed-length encoded slot bytes for this scheme.
    type SlotBytes;

    /// Unwrapped secret key type for this scheme.
    type Key;

    /// Parse and validate a slot from its canonical encoding.
    fn from_bytes(bytes: &[u8]) -> Result<Self>
    where
        Self: Sized;

    /// Encode the slot to its canonical fixed-length representation.
    fn to_bytes(&self) -> Self::SlotBytes;

    /// Unwrap the secret key using the caller-supplied credential bytes.
    fn unwrap(&self, key: SecretBuf) -> Result<Self::Key>;
}
