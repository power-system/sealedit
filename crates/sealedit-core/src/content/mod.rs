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
pub use registry::aead_from_id;
pub use xchacha20::XChaCha20Poly1305Aead;

/// Fixed header prefix before the algorithm-dependent `content_nonce`:
/// `magic(7) || version(1) || aead_id(1) || generation(8)
/// || parent_node_seed(16) || leaf_node_seed(16)`.
pub const CONTENT_HEADER_PREFIX_LEN: usize = 49;

/// Content `aead_id` for XChaCha20-Poly1305.
pub const AEAD_XCHACHA20_POLY1305_ID: u8 = 0x01;

/// Content `aead_id` for AES-256-GCM-SIV.
pub const AEAD_AES256_GCM_SIV_ID: u8 = 0x02;
