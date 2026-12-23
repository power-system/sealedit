use super::aes::{AEAD_AES256_GCM_SIV_ID, Aes256GcmSivAead};
use super::xchacha20::{AEAD_XCHACHA20_POLY1305_ID, XChaCha20Poly1305Aead};
use super::{ContentAead, aead_from_id};
use crate::error::Error;
use crate::header::HEADER_PREFIX_LEN;
use crate::secret::SecretBytes;

fn test_key(byte: u8) -> SecretBytes<32> {
    SecretBytes::<32>::new([byte; 32])
}

fn xchacha() -> impl ContentAead {
    aead_from_id(AEAD_XCHACHA20_POLY1305_ID).expect("supported aead id")
}

fn test_aad(aead: &impl ContentAead) -> Vec<u8> {
    (0..HEADER_PREFIX_LEN + aead.nonce_len())
        .map(|i| i as u8)
        .collect()
}

fn test_nonce(aead: &impl ContentAead) -> Vec<u8> {
    (0..aead.nonce_len()).map(|i| 0xc0 ^ i as u8).collect()
}

#[test]
fn round_trips_plaintext() {
    let aead = xchacha();
    let key = test_key(0x11);
    let nonce = test_nonce(&aead);
    let aad = test_aad(&aead);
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
    let nonce = test_nonce(&aead);
    let aad = test_aad(&aead);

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
    let nonce = test_nonce(&aead);
    let aad = test_aad(&aead);
    let ciphertext = aead
        .encrypt(&key, &nonce, &aad, b"authenticated header")
        .expect("encrypt");

    for i in 0..aad.len() {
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
    let nonce = test_nonce(&aead);
    let aad = test_aad(&aead);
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
    let nonce = test_nonce(&aead);
    let aad = test_aad(&aead);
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
    let nonce = test_nonce(&aead);
    let aad = test_aad(&aead);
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
    let nonce = test_nonce(&aead);
    let aad = test_aad(&aead);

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
    let chacha = aead_from_id(AEAD_XCHACHA20_POLY1305_ID).expect("chacha id");
    assert_eq!(chacha.id(), AEAD_XCHACHA20_POLY1305_ID);
    assert_eq!(chacha.nonce_len(), 24);
    assert_eq!(chacha.tag_len(), 16);
    assert_eq!(HEADER_PREFIX_LEN + chacha.nonce_len(), 73);

    let aes = aead_from_id(AEAD_AES256_GCM_SIV_ID).expect("aes id");
    assert_eq!(aes.id(), AEAD_AES256_GCM_SIV_ID);
    assert_eq!(aes.nonce_len(), 12);
    assert_eq!(aes.tag_len(), 16);
    assert_eq!(HEADER_PREFIX_LEN + aes.nonce_len(), 61);

    let _: XChaCha20Poly1305Aead = XChaCha20Poly1305Aead;
    let _: Aes256GcmSivAead = Aes256GcmSivAead;
    assert_eq!(XChaCha20Poly1305Aead::AEAD_ID, AEAD_XCHACHA20_POLY1305_ID);
    assert_eq!(Aes256GcmSivAead::AEAD_ID, AEAD_AES256_GCM_SIV_ID);
    assert_eq!(XChaCha20Poly1305Aead::NONCE_LEN, 24);
    assert_eq!(Aes256GcmSivAead::NONCE_LEN, 12);
}

#[test]
fn unknown_and_slot_only_aead_ids_are_rejected() {
    for id in [0x00, 0x03, 0x04, 0xff] {
        let err = match aead_from_id(id) {
            Ok(_) => panic!("aead_id {id:#04x} must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::UnsupportedAead(rejected) if rejected == id),
            "unexpected error for aead_id {id:#04x}: {err:?}"
        );
    }
}

#[test]
fn aes_content_aead_is_dispatched_but_backend_is_not_wired_yet() {
    let aead = aead_from_id(AEAD_AES256_GCM_SIV_ID).expect("aes id");
    let nonce = aead.random_nonce();
    let aad = vec![0u8; HEADER_PREFIX_LEN + aead.nonce_len()];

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
    let aad = vec![0u8; HEADER_PREFIX_LEN + aead.nonce_len()];

    let short_nonce = &nonce[..aead.nonce_len() - 1];
    assert!(matches!(
        aead.encrypt(&key, short_nonce, &aad, b"data"),
        Err(Error::AuthFailed)
    ));

    let short_aad = &aad[..aad.len() - 1];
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
    for id in [AEAD_XCHACHA20_POLY1305_ID, AEAD_AES256_GCM_SIV_ID] {
        let aead = aead_from_id(id).expect("registered aead id");
        let first = aead.random_nonce();
        let second = aead.random_nonce();
        assert_eq!(first.len(), aead.nonce_len());
        assert_ne!(first, second);
    }
}
