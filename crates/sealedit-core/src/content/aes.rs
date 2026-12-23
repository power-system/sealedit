//! AES-256-GCM-SIV content AEAD placeholder (`aead_id = 0x02`).

use crate::error::{Error, Result};
use crate::secret::SecretBuf;
use crate::secret::SecretBytes;

use super::content_trait::ContentAead;
use super::validation::{validate_ciphertext_len, validate_nonce_and_aad};

/// Content `aead_id` for AES-256-GCM-SIV.
pub const AEAD_AES256_GCM_SIV_ID: u8 = 0x02;

/// AES-256-GCM-SIV content AEAD: 12-byte nonce, 16-byte tag.
///
/// Reserved by the v1 format; operations are rejected as
/// [`Error::UnsupportedAead`] until a backend is implemented.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmSivAead;

impl ContentAead for Aes256GcmSivAead {
    const AEAD_ID: u8 = AEAD_AES256_GCM_SIV_ID;
    const NONCE_LEN: usize = 12;

    fn tag_len(&self) -> usize {
        16
    }

    fn encrypt(
        &self,
        _key: &SecretBytes<32>,
        nonce: &[u8],
        aad: &[u8],
        _plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        validate_nonce_and_aad(self, nonce, aad)?;
        Err(Error::UnsupportedAead(self.id()))
    }

    fn decrypt(
        &self,
        _key: &SecretBytes<32>,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuf> {
        validate_nonce_and_aad(self, nonce, aad)?;
        validate_ciphertext_len(self, ciphertext)?;
        Err(Error::UnsupportedAead(self.id()))
    }
}

#[cfg(test)]
mod tests {
    use super::{AEAD_AES256_GCM_SIV_ID, Aes256GcmSivAead};
    use crate::content::ContentAead;
    use crate::error::Error;
    use crate::header::HEADER_PREFIX_LEN;
    use crate::secret::SecretBytes;

    #[test]
    fn backend_reports_unsupported_without_panicking() {
        let aead = Aes256GcmSivAead;
        let key = SecretBytes::<32>::new([0x11; 32]);
        let nonce = aead.random_nonce();
        let aad = vec![0u8; HEADER_PREFIX_LEN + aead.nonce_len()];

        let err = aead
            .encrypt(&key, &nonce, &aad, b"plaintext")
            .expect_err("aes encryption must be unsupported");
        assert!(matches!(
            err,
            Error::UnsupportedAead(AEAD_AES256_GCM_SIV_ID)
        ));

        let err = match aead.decrypt(&key, &nonce, &aad, &[0u8; 16]) {
            Ok(_) => panic!("aes decryption must be unsupported"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            Error::UnsupportedAead(AEAD_AES256_GCM_SIV_ID)
        ));
    }
}
