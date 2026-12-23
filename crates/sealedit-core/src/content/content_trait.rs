//! Content AEAD trait.

use crate::error::Result;
use crate::secret::SecretBuf;
use crate::secret::SecretBytes;

/// One content AEAD algorithm from its header id and lengths to encryption and
/// decryption.
///
/// Each algorithm lives in its own module and implements this trait. Adding a
/// new content algorithm means adding a new implementation file and registering
/// its `aead_id` in [`super::aead_from_id`].
pub trait ContentAead {
    /// Content `aead_id` byte stored in the header and bound into content AAD.
    const AEAD_ID: u8;

    /// Nonce length in bytes for this content AEAD.
    const NONCE_LEN: usize;

    /// Content `aead_id` byte stored in the header and bound into content AAD.
    fn id(&self) -> u8 {
        Self::AEAD_ID
    }

    /// Nonce length in bytes for this content AEAD.
    fn nonce_len(&self) -> usize {
        Self::NONCE_LEN
    }

    /// Authentication tag length in bytes for this content AEAD.
    fn tag_len(&self) -> usize;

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
    /// `aad` must be the complete file header
    /// ([`crate::header::HEADER_PREFIX_LEN`] + `nonce_len()` bytes) and
    /// `nonce` must be `nonce_len()` bytes; a length mismatch is rejected as
    /// [`crate::error::Error::AuthFailed`]. Returns
    /// `ciphertext || tag(tag_len())`.
    fn encrypt(
        &self,
        key: &SecretBytes<32>,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    /// Decrypt `ciphertext || tag(tag_len())` under `key`, `nonce` and `aad`.
    ///
    /// `aad` must be the complete file header
    /// ([`crate::header::HEADER_PREFIX_LEN`] + `nonce_len()` bytes) and
    /// `nonce` must be `nonce_len()` bytes. Any integrity failure, including
    /// a ciphertext shorter than `tag_len()`, maps to
    /// [`crate::error::Error::AuthFailed`]. Plaintext is returned in a
    /// `SecretBuf` so it is erased when dropped.
    fn decrypt(
        &self,
        key: &SecretBytes<32>,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuf>;
}
