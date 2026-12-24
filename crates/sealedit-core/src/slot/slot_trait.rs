//! Slot trait for complete keystore slot schemes.
//!
//! Every slot starts with the fixed 12-byte [`SlotHeader`]. A decoder reads
//! `SlotHeader::from_bytes`, looks up `slot_body_len(header.slot_type())`, and
//! passes `(header, body)` to `RegistrySlot::from_parts`. `SLOT_TYPE`
//! identifies the scheme, which determines the body layout and `slot_aad`
//! composition. Implementations own the whole process for their slot kind.
//! For the v1 Argon2 password slot that is `Argon2id -> PK -> HKDF wrap_key ->
//! XChaCha20-Poly1305 -> SecretBuf`. Future RSA/ECC/KEM slots implement this
//! same trait in their own files.

use crate::error::Result;
use crate::secret::SecretBuf;
use crate::slot::header::SlotHeader;

/// One complete keystore slot scheme from its header, body and credentials
/// to an unwrapped key of `key_len()` bytes.
pub trait Slot {
    /// Slot scheme id stored in the header and bound into `slot_aad`.
    const SLOT_TYPE: u8;

    /// Canonical encoded slot length in bytes for this slot scheme.
    const SLOT_LEN: usize;

    /// Length of the unwrapped secret key in bytes.
    const KEY_LEN: usize;

    /// Expected byte length of the wrapped key encoding.
    const WRAPPED_LEN: usize;

    /// Slot scheme id for this slot.
    fn slot_type(&self) -> u8 {
        Self::SLOT_TYPE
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

    /// Borrow the fixed slot header.
    fn header(&self) -> &SlotHeader;

    /// Parse and validate a slot from its decoded header and body.
    fn from_parts(header: SlotHeader, body: &[u8]) -> Result<Self>
    where
        Self: Sized;

    /// Encode the complete slot, including its fixed header.
    fn to_bytes(&self) -> Vec<u8>;

    /// Unwrap the secret key using the caller-supplied credential bytes.
    ///
    /// The returned buffer is `key_len()` bytes long and erased when dropped.
    fn unwrap(&self, key: SecretBuf) -> Result<SecretBuf>;
}
