//! XChaCha20-Poly1305 content AEAD (`aead_id = 0x01`).

use crate::error::Result;
use crate::secret::SecretBuf;
use crate::secret::SecretBytes;
use crate::xchacha::{decrypt_xchacha20_poly1305, encrypt_xchacha20_poly1305};

use super::content_trait::ContentAead;
use super::validation::{validate_ciphertext_len, validate_nonce_and_aad};

/// Content `aead_id` for XChaCha20-Poly1305.
pub const AEAD_XCHACHA20_POLY1305_ID: u8 = 0x01;

/// XChaCha20-Poly1305 content AEAD: 24-byte nonce, 16-byte tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XChaCha20Poly1305Aead;

impl ContentAead for XChaCha20Poly1305Aead {
    const AEAD_ID: u8 = AEAD_XCHACHA20_POLY1305_ID;
    const NONCE_LEN: usize = 24;

    fn tag_len(&self) -> usize {
        16
    }

    fn encrypt(
        &self,
        key: &SecretBytes<32>,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        validate_nonce_and_aad(self, nonce, aad)?;
        encrypt_xchacha20_poly1305(key, nonce, aad, plaintext)
    }

    fn decrypt(
        &self,
        key: &SecretBytes<32>,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuf> {
        validate_nonce_and_aad(self, nonce, aad)?;
        validate_ciphertext_len(self, ciphertext)?;
        decrypt_xchacha20_poly1305(key, nonce, aad, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::XChaCha20Poly1305Aead;
    use crate::content::ContentAead;
    use crate::error::Error;
    use crate::header::HEADER_PREFIX_LEN;
    use crate::secret::SecretBytes;

    #[test]
    fn backend_encrypts_and_decrypts() {
        let aead = XChaCha20Poly1305Aead;
        let key = SecretBytes::<32>::new([0x11; 32]);
        let nonce = aead.random_nonce();
        let aad = vec![0u8; HEADER_PREFIX_LEN + aead.nonce_len()];
        let plaintext = b"sealedit content payload";

        let ciphertext = aead
            .encrypt(&key, &nonce, &aad, plaintext)
            .expect("encrypt content");
        let recovered = aead
            .decrypt(&key, &nonce, &aad, &ciphertext)
            .expect("decrypt content");

        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn backend_rejects_short_ciphertext() {
        let aead = XChaCha20Poly1305Aead;
        let key = SecretBytes::<32>::new([0x11; 32]);
        let nonce = aead.random_nonce();
        let aad = vec![0u8; HEADER_PREFIX_LEN + aead.nonce_len()];

        let err = match aead.decrypt(&key, &nonce, &aad, &[0u8; 15]) {
            Ok(_) => panic!("short ciphertext must fail"),
            Err(err) => err,
        };
        assert!(matches!(err, Error::AuthFailed));
    }
}
