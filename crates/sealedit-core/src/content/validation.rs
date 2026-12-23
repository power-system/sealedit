//! Shared input validation for content AEAD implementations.

use crate::error::{Error, Result};
use crate::header::HEADER_PREFIX_LEN;

use super::ContentAead;

pub(crate) fn validate_nonce_and_aad<A: ContentAead + ?Sized>(
    aead: &A,
    nonce: &[u8],
    aad: &[u8],
) -> Result<()> {
    if nonce.len() != aead.nonce_len() || aad.len() != HEADER_PREFIX_LEN + aead.nonce_len() {
        return Err(Error::AuthFailed);
    }
    Ok(())
}

pub(crate) fn validate_ciphertext_len<A: ContentAead + ?Sized>(
    aead: &A,
    ciphertext: &[u8],
) -> Result<()> {
    if ciphertext.len() < aead.tag_len() {
        return Err(Error::AuthFailed);
    }
    Ok(())
}
