//! Content AEAD algorithm registry keyed by `aead_id`.

use crate::error::{Error, Result};
use crate::secret::SecretBuf;
use crate::secret::key::NodeKey;

use super::{Aes256GcmSivAead, ContentAead, XChaCha20Poly1305Aead};

/// Content AEAD implementation selected by `aead_from_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegistryAead {
    XChaCha20Poly1305(XChaCha20Poly1305Aead),
    Aes256GcmSiv(Aes256GcmSivAead),
}

impl ContentAead for RegistryAead {
    // A registry value dispatches multiple algorithms; call `id()` and
    // `nonce_len()` for the selected algorithm's runtime values.
    const AEAD_ID: u8 = 0;
    const NONCE_LEN: usize = 0;

    fn id(&self) -> u8 {
        match self {
            Self::XChaCha20Poly1305(aead) => aead.id(),
            Self::Aes256GcmSiv(aead) => aead.id(),
        }
    }

    fn nonce_len(&self) -> usize {
        match self {
            Self::XChaCha20Poly1305(aead) => aead.nonce_len(),
            Self::Aes256GcmSiv(aead) => aead.nonce_len(),
        }
    }

    fn tag_len(&self) -> usize {
        match self {
            Self::XChaCha20Poly1305(aead) => aead.tag_len(),
            Self::Aes256GcmSiv(aead) => aead.tag_len(),
        }
    }

    fn encrypt(
        &self,
        key: &NodeKey,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::XChaCha20Poly1305(aead) => aead.encrypt(key, nonce, aad, plaintext),
            Self::Aes256GcmSiv(aead) => aead.encrypt(key, nonce, aad, plaintext),
        }
    }

    fn decrypt(
        &self,
        key: &NodeKey,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuf> {
        match self {
            Self::XChaCha20Poly1305(aead) => aead.decrypt(key, nonce, aad, ciphertext),
            Self::Aes256GcmSiv(aead) => aead.decrypt(key, nonce, aad, ciphertext),
        }
    }
}

/// Decode a content `aead_id` into its AEAD implementation.
///
/// Unknown ids and slot-only ids (such as the `0x03` hybrid slot id) are
/// rejected with [`Error::UnsupportedAead`], never guessed.
pub fn aead_from_id(id: u8) -> Result<impl ContentAead> {
    match id {
        XChaCha20Poly1305Aead::AEAD_ID => {
            Ok(RegistryAead::XChaCha20Poly1305(XChaCha20Poly1305Aead))
        }
        Aes256GcmSivAead::AEAD_ID => Ok(RegistryAead::Aes256GcmSiv(Aes256GcmSivAead)),
        _ => Err(Error::UnsupportedAead(id)),
    }
}

/// Return the content nonce length for a registered `aead_id`.
///
/// Unknown ids and slot-only ids (such as the `0x03` hybrid slot id) are
/// rejected with [`Error::UnsupportedAead`], never guessed.
pub fn nonce_len(id: u8) -> Result<usize> {
    match id {
        XChaCha20Poly1305Aead::AEAD_ID => Ok(XChaCha20Poly1305Aead::NONCE_LEN),
        Aes256GcmSivAead::AEAD_ID => Ok(Aes256GcmSivAead::NONCE_LEN),
        _ => Err(Error::UnsupportedAead(id)),
    }
}
