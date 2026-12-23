//! Slot trait for complete keystore slot schemes.

use crate::error::Result;
use crate::secret::SecretBytes;

/// One complete keystore slot scheme from slot metadata and credentials to
/// `SecretBytes<32>`.
///
/// Implementations own the whole process for their slot kind. For the v1
/// Argon2 password slot that is `Argon2id -> PK -> HKDF wrap_key ->
/// XChaCha20-Poly1305 -> SecretBytes<32>`. Future RSA/ECC/KEM slots implement this same
/// trait in their own files.
pub trait Slot {
    /// Slot wrapping algorithm id byte stored in the slot and bound into AAD.
    fn algo_id(&self) -> u8;

    /// Expected byte length of the wrapped root key encoding.
    fn wrapped_len(&self) -> usize;

    /// Wrap `root_key` into this slot's encoding.
    fn wrap_root_key(&self, root_key: &SecretBytes<32>) -> Result<Vec<u8>>;

    /// Recover `root_key` from this slot's wrapped encoding.
    fn unwrap_root_key(&self, wrapped_root_key: &[u8]) -> Result<SecretBytes<32>>;
}
