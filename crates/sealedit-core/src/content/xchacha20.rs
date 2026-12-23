//! XChaCha20-Poly1305 content AEAD (`aead_id = 0x01`).

use crate::error::Result;
use crate::secret::SecretBuf;
use crate::secret::key::NodeKey;
use crate::xchacha::{decrypt_xchacha20_poly1305, encrypt_xchacha20_poly1305};

use super::AEAD_XCHACHA20_POLY1305_ID;
use super::content_trait::ContentAead;
use super::validation::{validate_ciphertext_len, validate_nonce_and_aad};

/// XChaCha20-Poly1305 content AEAD: 24-byte nonce, 16-byte tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XChaCha20Poly1305Aead;

impl ContentAead for XChaCha20Poly1305Aead {
    fn id(&self) -> u8 {
        AEAD_XCHACHA20_POLY1305_ID
    }

    fn nonce_len(&self) -> usize {
        24
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn encrypt(
        &self,
        key: &NodeKey,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        validate_nonce_and_aad(self, nonce, aad)?;
        encrypt_xchacha20_poly1305(key, nonce, aad, plaintext)
    }

    fn decrypt(
        &self,
        key: &NodeKey,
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
    use crate::secret::key::NodeKey;

    #[test]
    fn backend_encrypts_and_decrypts() {
        let aead = XChaCha20Poly1305Aead;
        let key = NodeKey::new([0x11; 32]);
        let nonce = aead.random_nonce();
        let aad = vec![0u8; aead.header_len()];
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
        let key = NodeKey::new([0x11; 32]);
        let nonce = aead.random_nonce();
        let aad = vec![0u8; aead.header_len()];

        let err = match aead.decrypt(&key, &nonce, &aad, &[0u8; 15]) {
            Ok(_) => panic!("short ciphertext must fail"),
            Err(err) => err,
        };
        assert!(matches!(err, Error::AuthFailed));
    }
}
