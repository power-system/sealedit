//! Content AEAD algorithm registry keyed by `aead_id`.

use crate::error::{Error, Result};
use crate::secret::SecretBuf;
use crate::secret::SecretBytes;

use super::{Aes256GcmSivAead, ContentAead, XChaCha20Poly1305Aead};

/// Generate the content AEAD registry from `Variant => Backend` pairs.
macro_rules! registry_aead {
    ($($variant:ident => $backend:ty),+ $(,)?) => {
        /// Content AEAD implementation selected by `aead_from_id`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum RegistryAead {
            $($variant($backend),)+
        }

        impl ContentAead for RegistryAead {
            // A registry value dispatches multiple algorithms; call `id()` and
            // `nonce_len()` for the selected algorithm's runtime values.
            const AEAD_ID: u8 = 0;
            const NONCE_LEN: usize = 0;

            fn id(&self) -> u8 {
                match self {
                    $(Self::$variant(aead) => aead.id(),)+
                }
            }

            fn nonce_len(&self) -> usize {
                match self {
                    $(Self::$variant(aead) => aead.nonce_len(),)+
                }
            }

            fn tag_len(&self) -> usize {
                match self {
                    $(Self::$variant(aead) => aead.tag_len(),)+
                }
            }

            fn encrypt(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8],
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<Vec<u8>> {
                match self {
                    $(Self::$variant(aead) => aead.encrypt(key, nonce, aad, plaintext),)+
                }
            }

            fn decrypt(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8],
                aad: &[u8],
                ciphertext: &[u8],
            ) -> Result<SecretBuf> {
                match self {
                    $(Self::$variant(aead) => aead.decrypt(key, nonce, aad, ciphertext),)+
                }
            }
        }

        /// Decode a content `aead_id` into its AEAD implementation.
        ///
        /// Unknown ids and slot-only ids (such as the `0x03` hybrid slot id) are
        /// rejected with [`Error::UnsupportedAead`], never guessed.
        pub fn aead_from_id(id: u8) -> Result<impl ContentAead> {
            match id {
                $(
                    <$backend as ContentAead>::AEAD_ID => {
                        Ok(RegistryAead::$variant(<$backend as Default>::default()))
                    }
                )+
                _ => Err(Error::UnsupportedAead(id)),
            }
        }

        /// Return the content nonce length for a registered `aead_id`.
        ///
        /// Unknown ids and slot-only ids (such as the `0x03` hybrid slot id) are
        /// rejected with [`Error::UnsupportedAead`], never guessed.
        pub fn nonce_len(id: u8) -> Result<usize> {
            match id {
                $(
                    <$backend as ContentAead>::AEAD_ID => {
                        Ok(<$backend as ContentAead>::NONCE_LEN)
                    }
                )+
                _ => Err(Error::UnsupportedAead(id)),
            }
        }
    };
}

registry_aead! {
    XChaCha20Poly1305 => XChaCha20Poly1305Aead,
    Aes256GcmSiv      => Aes256GcmSivAead,
}
