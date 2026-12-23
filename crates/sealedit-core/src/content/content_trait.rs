//! Content AEAD trait.

use crate::error::Result;
use crate::secret::SecretBuf;
use crate::secret::key::NodeKey;

use super::CONTENT_HEADER_PREFIX_LEN;

/// One content AEAD algorithm from its header id and lengths to encryption and
/// decryption.
///
/// Each algorithm lives in its own module and implements this trait. Adding a
/// new content algorithm means adding a new implementation file and registering
/// its `aead_id` in [`super::aead_from_id`].
pub trait ContentAead {
    /// Content `aead_id` byte stored in the header and bound into content AAD.
    fn id(&self) -> u8;

    /// Nonce length in bytes for this content AEAD.
    fn nonce_len(&self) -> usize;

    /// Authentication tag length in bytes for this content AEAD.
    fn tag_len(&self) -> usize;

    /// Header and content-AAD length in bytes: `49 + nonce_len`.
    fn header_len(&self) -> usize {
        CONTENT_HEADER_PREFIX_LEN + self.nonce_len()
    }

    /// Generate a fresh random nonce of `nonce_len()` bytes.
    ///
    /// Nonces are drawn from the OS-backed thread RNG and must never be
    /// reused under one key.
    fn random_nonce(&self) -> Vec<u8> {
        let mut nonce = vec![0u8; self.nonce_len()];
        rand::fill(&mut nonce[..]);
        nonce
    }

    /// Encrypt `plaintext` under `key`, `nonce` and `aad`.
    ///
    /// `aad` must be the complete file header (`header_len()` bytes) and
    /// `nonce` must be `nonce_len()` bytes; a length mismatch is rejected as
    /// [`crate::error::Error::AuthFailed`]. Returns
    /// `ciphertext || tag(tag_len())`.
    fn encrypt(&self, key: &NodeKey, nonce: &[u8], aad: &[u8], plaintext: &[u8])
    -> Result<Vec<u8>>;

    /// Decrypt `ciphertext || tag(tag_len())` under `key`, `nonce` and `aad`.
    ///
    /// `aad` must be the complete file header (`header_len()` bytes) and
    /// `nonce` must be `nonce_len()` bytes. Any integrity failure, including
    /// a ciphertext shorter than `tag_len()`, maps to
    /// [`crate::error::Error::AuthFailed`]. Plaintext is returned in a
    /// `SecretBuf` so it is erased when dropped.
    fn decrypt(
        &self,
        key: &NodeKey,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuf>;
}
