//! Content AEAD selection and wrapper for the v1 file body.
//!
//! The header `aead_id` selects the content AEAD and therefore `nonce_len`,
//! `tag_len` and the header/content-AAD length (`49 + nonce_len`). Each
//! algorithm lives in its own module and implements [`ContentAead`]; adding a
//! new content algorithm is a new implementation file plus a registration in
//! [`aead_from_id`], without modifying existing algorithms.

pub mod aes;
mod content_trait;
mod registry;
#[cfg(test)]
mod tests;
mod validation;
pub mod xchacha20;

pub use aes::Aes256GcmSivAead;
pub use content_trait::ContentAead;
pub use registry::{aead_from_id, nonce_len};
pub use xchacha20::XChaCha20Poly1305Aead;
