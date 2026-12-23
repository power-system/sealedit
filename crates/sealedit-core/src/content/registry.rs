//! Content AEAD algorithm registry keyed by `aead_id`.

use crate::error::{Error, Result};

use super::{Aes256GcmSivAead, ContentAead, XChaCha20Poly1305Aead};

const XCHACHA20_POLY1305: XChaCha20Poly1305Aead = XChaCha20Poly1305Aead;
const AES256_GCM_SIV: Aes256GcmSivAead = Aes256GcmSivAead;

/// Registered content AEAD implementations, keyed by their `aead_id`.
const CONTENT_AEADS: &[&dyn ContentAead] = &[&XCHACHA20_POLY1305, &AES256_GCM_SIV];

/// Decode a content `aead_id` into its AEAD implementation.
///
/// Unknown ids and slot-only ids (such as the `0x03` hybrid slot id) are
/// rejected with [`Error::UnsupportedAead`], never guessed.
pub fn aead_from_id(id: u8) -> Result<&'static dyn ContentAead> {
    CONTENT_AEADS
        .iter()
        .copied()
        .find(|aead| aead.id() == id)
        .ok_or(Error::UnsupportedAead(id))
}
