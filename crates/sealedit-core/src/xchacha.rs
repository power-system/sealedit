//! Shared XChaCha20-Poly1305 key and nonce setup for content and slot AEADs.

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, Key, KeyInit, Nonce, Payload};

use crate::error::{Error, Result};
use crate::secret::{SecretBuf, SecretBytes};

pub(crate) fn encrypt_xchacha20_poly1305(
    key: &SecretBytes<32>,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = new_xchacha20_poly1305(key);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    cipher
        .encrypt(nonce_ref(nonce)?, payload)
        .map_err(|_| Error::AuthFailed)
}

pub(crate) fn decrypt_xchacha20_poly1305(
    key: &SecretBytes<32>,
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretBuf> {
    let cipher = new_xchacha20_poly1305(key);
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    let plaintext = cipher
        .decrypt(nonce_ref(nonce)?, payload)
        .map_err(|_| Error::AuthFailed)?;
    Ok(SecretBuf::from_vec(plaintext))
}

fn new_xchacha20_poly1305(key: &SecretBytes<32>) -> XChaCha20Poly1305 {
    let key: &Key<XChaCha20Poly1305> = (&key.as_bytes()[..])
        .try_into()
        .expect("32-byte key fits the XChaCha20Poly1305 key size");
    XChaCha20Poly1305::new(key)
}

fn nonce_ref(nonce: &[u8]) -> Result<&Nonce<XChaCha20Poly1305>> {
    nonce.try_into().map_err(|_| Error::AuthFailed)
}
