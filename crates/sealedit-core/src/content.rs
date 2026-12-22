//! Content AEAD selection and wrapper for the v1 file body.
//!
//! The header `aead_id` selects the content AEAD and therefore `nonce_len`,
//! `tag_len` and the header/content-AAD length (`49 + nonce_len`). Adding a
//! new content algorithm is a new `ContentAead` variant and match arm; the
//! fixed header prefix offsets never move.

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, Key, KeyInit, Nonce, Payload};

use crate::error::{Error, Result};
use crate::secret::SecretBuf;
use crate::secret::key::NodeKey;

/// Fixed header prefix before the algorithm-dependent `content_nonce`:
/// `magic(7) || version(1) || aead_id(1) || generation(8)
/// || parent_node_seed(16) || leaf_node_seed(16)`.
pub const CONTENT_HEADER_PREFIX_LEN: usize = 49;

/// Content `aead_id` for XChaCha20-Poly1305.
pub const AEAD_XCHACHA20_POLY1305_ID: u8 = 0x01;

/// Content `aead_id` for AES-256-GCM-SIV.
pub const AEAD_AES256_GCM_SIV_ID: u8 = 0x02;

/// Content AEAD algorithms allocated in the v1 `aead_id` id space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentAead {
    /// `aead_id = 0x01`: XChaCha20-Poly1305, 24-byte nonce, 16-byte tag.
    XChaCha20Poly1305,
    /// `aead_id = 0x02`: AES-256-GCM-SIV, 12-byte nonce, 16-byte tag.
    /// Reserved by the format; the backend is not wired yet, so operations
    /// dispatch to `Error::UnsupportedAead`.
    Aes256GcmSiv,
}

impl ContentAead {
    /// Decode a content `aead_id`.
    ///
    /// Unknown ids and slot-only ids (such as the `0x03` hybrid slot id) are
    /// rejected with [`Error::UnsupportedAead`], never guessed.
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            AEAD_XCHACHA20_POLY1305_ID => Ok(Self::XChaCha20Poly1305),
            AEAD_AES256_GCM_SIV_ID => Ok(Self::Aes256GcmSiv),
            _ => Err(Error::UnsupportedAead(id)),
        }
    }

    /// The `aead_id` byte for this content AEAD.
    pub const fn id(self) -> u8 {
        match self {
            Self::XChaCha20Poly1305 => AEAD_XCHACHA20_POLY1305_ID,
            Self::Aes256GcmSiv => AEAD_AES256_GCM_SIV_ID,
        }
    }

    /// Nonce length in bytes for this content AEAD.
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes256GcmSiv => 12,
        }
    }

    /// Authentication tag length in bytes for this content AEAD.
    pub const fn tag_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 | Self::Aes256GcmSiv => 16,
        }
    }

    /// Header and content-AAD length in bytes: `49 + nonce_len`.
    ///
    /// 73 bytes for XChaCha20-Poly1305 (`aead_id = 0x01`), 61 bytes for
    /// AES-256-GCM-SIV (`aead_id = 0x02`).
    pub const fn header_len(self) -> usize {
        CONTENT_HEADER_PREFIX_LEN + self.nonce_len()
    }

    /// Generate a fresh random nonce of `nonce_len()` bytes.
    ///
    /// Nonces are drawn from the OS-backed thread RNG and must never be
    /// reused under one key.
    pub fn random_nonce(self) -> Vec<u8> {
        let mut nonce = vec![0u8; self.nonce_len()];
        rand::fill(&mut nonce[..]);
        nonce
    }

    /// Encrypt `plaintext` under `key`, `nonce` and `aad`.
    ///
    /// `aad` must be the complete file header (`header_len()` bytes) and
    /// `nonce` must be `nonce_len()` bytes; a length mismatch is rejected as
    /// [`Error::AuthFailed`]. Returns `ciphertext || tag(tag_len())`.
    pub fn encrypt(
        self,
        key: &NodeKey,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        self.check_lengths(nonce, aad)?;
        match self {
            Self::XChaCha20Poly1305 => encrypt_xchacha20_poly1305(key, nonce, aad, plaintext),
            Self::Aes256GcmSiv => Err(Error::UnsupportedAead(self.id())),
        }
    }

    /// Decrypt `ciphertext || tag(tag_len())` under `key`, `nonce` and `aad`.
    ///
    /// `aad` must be the complete file header (`header_len()` bytes) and
    /// `nonce` must be `nonce_len()` bytes. Any integrity failure, including
    /// a ciphertext shorter than `tag_len()`, maps to [`Error::AuthFailed`].
    /// Plaintext is returned in a `SecretBuf` so it is erased when dropped.
    pub fn decrypt(
        self,
        key: &NodeKey,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuf> {
        self.check_lengths(nonce, aad)?;
        if ciphertext.len() < self.tag_len() {
            return Err(Error::AuthFailed);
        }
        match self {
            Self::XChaCha20Poly1305 => decrypt_xchacha20_poly1305(key, nonce, aad, ciphertext),
            Self::Aes256GcmSiv => Err(Error::UnsupportedAead(self.id())),
        }
    }

    fn check_lengths(self, nonce: &[u8], aad: &[u8]) -> Result<()> {
        if nonce.len() != self.nonce_len() || aad.len() != self.header_len() {
            return Err(Error::AuthFailed);
        }
        Ok(())
    }
}

fn encrypt_xchacha20_poly1305(
    key: &NodeKey,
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

fn decrypt_xchacha20_poly1305(
    key: &NodeKey,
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

fn new_xchacha20_poly1305(key: &NodeKey) -> XChaCha20Poly1305 {
    let key: &Key<XChaCha20Poly1305> = (&key.as_bytes()[..])
        .try_into()
        .expect("32-byte key fits the XChaCha20Poly1305 key size");
    XChaCha20Poly1305::new(key)
}

fn nonce_ref(nonce: &[u8]) -> Result<&Nonce<XChaCha20Poly1305>> {
    nonce.try_into().map_err(|_| Error::AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::{
        AEAD_AES256_GCM_SIV_ID, AEAD_XCHACHA20_POLY1305_ID, CONTENT_HEADER_PREFIX_LEN, ContentAead,
    };
    use crate::error::Error;
    use crate::secret::key::NodeKey;

    fn test_key(byte: u8) -> NodeKey {
        NodeKey::new([byte; 32])
    }

    fn xchacha() -> ContentAead {
        ContentAead::from_id(AEAD_XCHACHA20_POLY1305_ID).expect("supported aead id")
    }

    fn test_aad(aead: ContentAead) -> Vec<u8> {
        (0..aead.header_len()).map(|i| i as u8).collect()
    }

    fn test_nonce(aead: ContentAead) -> Vec<u8> {
        (0..aead.nonce_len()).map(|i| 0xc0 ^ i as u8).collect()
    }

    #[test]
    fn round_trips_plaintext() {
        let aead = xchacha();
        let key = test_key(0x11);
        let nonce = test_nonce(aead);
        let aad = test_aad(aead);
        let plaintext = b"sealedit content payload";

        let ciphertext = aead
            .encrypt(&key, &nonce, &aad, plaintext)
            .expect("encrypt content");
        let recovered = aead
            .decrypt(&key, &nonce, &aad, &ciphertext)
            .expect("decrypt content");

        assert_eq!(recovered.as_slice(), plaintext);
        assert_ne!(ciphertext.as_slice(), plaintext);
        assert_eq!(ciphertext.len(), plaintext.len() + aead.tag_len());
    }

    #[test]
    fn empty_plaintext_produces_tag_only_ciphertext() {
        let aead = xchacha();
        let key = test_key(0x11);
        let nonce = test_nonce(aead);
        let aad = test_aad(aead);

        let ciphertext = aead
            .encrypt(&key, &nonce, &aad, b"")
            .expect("encrypt empty content");
        let recovered = aead
            .decrypt(&key, &nonce, &aad, &ciphertext)
            .expect("decrypt empty content");

        assert_eq!(ciphertext.len(), aead.tag_len());
        assert!(recovered.is_empty());
    }

    #[test]
    fn tampering_any_content_aad_byte_fails_authentication() {
        let aead = xchacha();
        let key = test_key(0x11);
        let nonce = test_nonce(aead);
        let aad = test_aad(aead);
        let ciphertext = aead
            .encrypt(&key, &nonce, &aad, b"authenticated header")
            .expect("encrypt");

        for i in 0..aead.header_len() {
            let mut tampered_aad = aad.clone();
            tampered_aad[i] ^= 0x01;

            let err = match aead.decrypt(&key, &nonce, &tampered_aad, &ciphertext) {
                Ok(_) => panic!("tampered content AAD byte {i} must fail authentication"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::AuthFailed),
                "unexpected error for content AAD byte {i}: {err:?}"
            );
        }
    }

    #[test]
    fn tampering_any_ciphertext_or_tag_byte_fails_authentication() {
        let aead = xchacha();
        let key = test_key(0x11);
        let nonce = test_nonce(aead);
        let aad = test_aad(aead);
        let ciphertext = aead
            .encrypt(&key, &nonce, &aad, b"authenticated body")
            .expect("encrypt");

        for i in 0..ciphertext.len() {
            let mut tampered = ciphertext.clone();
            tampered[i] ^= 0x80;

            let err = match aead.decrypt(&key, &nonce, &aad, &tampered) {
                Ok(_) => panic!("tampered ciphertext byte {i} must fail authentication"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::AuthFailed),
                "unexpected error for ciphertext byte {i}: {err:?}"
            );
        }
    }

    #[test]
    fn wrong_nonce_fails_authentication() {
        let aead = xchacha();
        let key = test_key(0x11);
        let nonce = test_nonce(aead);
        let aad = test_aad(aead);
        let ciphertext = aead
            .encrypt(&key, &nonce, &aad, b"nonce bound")
            .expect("encrypt");

        let mut other_nonce = nonce;
        other_nonce[0] ^= 0x01;
        let err = aead
            .decrypt(&key, &other_nonce, &aad, &ciphertext)
            .err()
            .expect("wrong nonce must fail");
        assert!(matches!(err, Error::AuthFailed));
    }

    #[test]
    fn wrong_key_fails_authentication() {
        let aead = xchacha();
        let nonce = test_nonce(aead);
        let aad = test_aad(aead);
        let ciphertext = aead
            .encrypt(&test_key(0x11), &nonce, &aad, b"key bound")
            .expect("encrypt");

        let err = aead
            .decrypt(&test_key(0x12), &nonce, &aad, &ciphertext)
            .err()
            .expect("wrong key must fail");
        assert!(matches!(err, Error::AuthFailed));
    }

    #[test]
    fn ciphertext_shorter_than_tag_fails_authentication() {
        let aead = xchacha();
        let key = test_key(0x11);
        let nonce = test_nonce(aead);
        let aad = test_aad(aead);

        for len in 0..aead.tag_len() {
            let err = aead
                .decrypt(&key, &nonce, &aad, &vec![0u8; len])
                .err()
                .unwrap_or_else(|| panic!("ciphertext of {len} bytes must be rejected"));
            assert!(
                matches!(err, Error::AuthFailed),
                "unexpected error for {len}-byte ciphertext: {err:?}"
            );
        }
    }

    #[test]
    fn aead_id_selects_algorithm_and_lengths() {
        let chacha = ContentAead::from_id(AEAD_XCHACHA20_POLY1305_ID).expect("chacha id");
        assert_eq!(chacha, ContentAead::XChaCha20Poly1305);
        assert_eq!(chacha.id(), AEAD_XCHACHA20_POLY1305_ID);
        assert_eq!(chacha.nonce_len(), 24);
        assert_eq!(chacha.tag_len(), 16);
        assert_eq!(chacha.header_len(), 73);
        assert_eq!(
            chacha.header_len(),
            CONTENT_HEADER_PREFIX_LEN + chacha.nonce_len()
        );

        let aes = ContentAead::from_id(AEAD_AES256_GCM_SIV_ID).expect("aes id");
        assert_eq!(aes, ContentAead::Aes256GcmSiv);
        assert_eq!(aes.id(), AEAD_AES256_GCM_SIV_ID);
        assert_eq!(aes.nonce_len(), 12);
        assert_eq!(aes.tag_len(), 16);
        assert_eq!(aes.header_len(), 61);
    }

    #[test]
    fn unknown_and_slot_only_aead_ids_are_rejected() {
        for id in [0x00, 0x03, 0x04, 0xff] {
            let err = ContentAead::from_id(id).expect_err("id must be rejected");
            assert!(
                matches!(err, Error::UnsupportedAead(rejected) if rejected == id),
                "unexpected error for aead_id {id:#04x}: {err:?}"
            );
        }
    }

    #[test]
    fn aes_content_aead_is_dispatched_but_backend_is_not_wired_yet() {
        let aead = ContentAead::from_id(AEAD_AES256_GCM_SIV_ID).expect("aes id");
        let nonce = aead.random_nonce();
        let aad = vec![0u8; aead.header_len()];

        let err = match aead.encrypt(&test_key(0x11), &nonce, &aad, b"plaintext") {
            Ok(_) => panic!("aes encryption must be rejected until implemented"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            Error::UnsupportedAead(AEAD_AES256_GCM_SIV_ID)
        ));

        let err = match aead.decrypt(&test_key(0x11), &nonce, &aad, &[0u8; 16]) {
            Ok(_) => panic!("aes decryption must be rejected until implemented"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            Error::UnsupportedAead(AEAD_AES256_GCM_SIV_ID)
        ));
    }

    #[test]
    fn malformed_nonce_or_aad_length_is_rejected() {
        let aead = xchacha();
        let key = test_key(0x11);
        let nonce = aead.random_nonce();
        let aad = vec![0u8; aead.header_len()];

        let short_nonce = &nonce[..aead.nonce_len() - 1];
        assert!(matches!(
            aead.encrypt(&key, short_nonce, &aad, b"data"),
            Err(Error::AuthFailed)
        ));

        let short_aad = &aad[..aead.header_len() - 1];
        assert!(matches!(
            aead.encrypt(&key, &nonce, short_aad, b"data"),
            Err(Error::AuthFailed)
        ));
        assert!(matches!(
            aead.decrypt(&key, &nonce, short_aad, &[0u8; 16]),
            Err(Error::AuthFailed)
        ));
    }

    #[test]
    fn random_nonce_uses_aead_nonce_length() {
        for aead in [ContentAead::XChaCha20Poly1305, ContentAead::Aes256GcmSiv] {
            let first = aead.random_nonce();
            let second = aead.random_nonce();
            assert_eq!(first.len(), aead.nonce_len());
            assert_ne!(first, second);
        }
    }
}
