//! v1 Argon2 password slot.
//!
//! The fixed 12-byte slot header is copied verbatim into `slot_aad`, binding
//! keystore-wide `revision`, `slot_count` and the slot's `slot_index`. Adding,
//! removing or reordering slots therefore requires re-wrapping every slot.
//!
//! Complete slot flow:
//! `password -> Argon2id(PK) -> HKDF(wrap_key) -> XChaCha20-Poly1305 -> SecretBytes<32>`.

use crate::error::{Error, Result};
use crate::hkdf::derive_wrap_key;
use crate::kdf::derive_password_key;
use crate::secret::{SecretBuf, SecretBytes};
use crate::slot::{Slot, SlotHeader};
use crate::xchacha::{decrypt_xchacha20_poly1305, encrypt_xchacha20_poly1305};

/// Length of the v1 Argon2 slot AAD in bytes.
pub const ARGON2_SLOT_AAD_LEN: usize = 64;

/// Length of the frozen v1 Argon2 slot encoding in bytes.
pub const ARGON2_SLOT_LEN: usize = 114;

/// Length of the Argon2 slot body following the fixed 12-byte header.
pub const ARGON2_SLOT_BODY_LEN: usize = 102;

/// Length of the unwrapped Argon2 slot key in bytes.
pub const ARGON2_KEY_LEN: usize = 32;

/// Slot type for the Argon2id password slot with XChaCha20-Poly1305 wrapping.
pub const ARGON2_SLOT_TYPE: u8 = 0x01;

/// Length of `wrapped_root_key`: 32-byte key plus 16-byte tag.
pub const ARGON2_WRAPPED_LEN: usize = 48;

/// KDF cost parameters stored in a keystore slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Number of passes.
    pub t_cost: u32,
    /// Parallelism lanes.
    pub p_cost: u32,
}

impl Default for Argon2Params {
    /// Default profile: 64 MiB, 3 passes, 4 lanes.
    fn default() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

/// Fixed fields bound into the 64-byte v1 Argon2 slot AAD.
///
/// The slot header is copied verbatim as the AAD prefix; `slot_type`
/// determines this body and AAD layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2SlotAad {
    /// Fixed slot header.
    pub header: SlotHeader,
    /// 24-byte slot nonce.
    pub nonce: [u8; 24],
    /// 16-byte KDF salt.
    pub salt: [u8; 16],
    /// Argon2id KDF cost parameters.
    pub params: Argon2Params,
}

impl Argon2SlotAad {
    /// Encode the slot AAD as the frozen 64-byte v1 sequence.
    pub fn to_bytes(&self) -> [u8; ARGON2_SLOT_AAD_LEN] {
        let mut aad = [0u8; ARGON2_SLOT_AAD_LEN];
        aad[0..12].copy_from_slice(&self.header.to_bytes());
        aad[12..36].copy_from_slice(&self.nonce);
        aad[36..52].copy_from_slice(&self.salt);
        aad[52..56].copy_from_slice(&self.params.m_cost.to_be_bytes());
        aad[56..60].copy_from_slice(&self.params.t_cost.to_be_bytes());
        aad[60..64].copy_from_slice(&self.params.p_cost.to_be_bytes());
        aad
    }
}

/// Complete v1 Argon2id password slot.
pub struct Argon2Slot {
    aad: Argon2SlotAad,
    wrapped: [u8; ARGON2_WRAPPED_LEN],
}

impl Argon2Slot {
    /// Wrap `secret` into a slot with the given frozen v1 AAD metadata.
    pub fn new(
        password: SecretBuf,
        secret: SecretBytes<ARGON2_KEY_LEN>,
        aad: Argon2SlotAad,
    ) -> Result<Self> {
        if aad.header.slot_type() != ARGON2_SLOT_TYPE {
            return Err(Error::UnsupportedSlotType(aad.header.slot_type()));
        }

        let derived_wrap_key = Self::derive_slot_wrap_key(&password, &aad)?;
        let aad_bytes = aad.to_bytes();
        let encrypted = encrypt_xchacha20_poly1305(
            &derived_wrap_key,
            &aad.nonce,
            &aad_bytes,
            secret.as_bytes(),
        )?;
        let wrapped: [u8; ARGON2_WRAPPED_LEN] = encrypted
            .try_into()
            .map_err(|bytes: Vec<u8>| Error::InvalidWrappedLen(bytes.len()))?;
        Ok(Self { aad, wrapped })
    }

    /// Borrow the slot's AAD metadata.
    pub fn aad(&self) -> &Argon2SlotAad {
        &self.aad
    }

    /// Borrow the slot's wrapped key bytes.
    pub fn wrapped(&self) -> &[u8; ARGON2_WRAPPED_LEN] {
        &self.wrapped
    }

    fn derive_slot_wrap_key(password: &SecretBuf, aad: &Argon2SlotAad) -> Result<SecretBytes<32>> {
        let pk = derive_password_key(password, &aad.salt, aad.params)?;
        Ok(derive_wrap_key(&pk, &aad.salt, aad.header.slot_type()))
    }

    fn read_u32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ])
    }
}

impl Slot for Argon2Slot {
    const SLOT_TYPE: u8 = ARGON2_SLOT_TYPE;
    const SLOT_LEN: usize = ARGON2_SLOT_LEN;
    const KEY_LEN: usize = ARGON2_KEY_LEN;
    const WRAPPED_LEN: usize = ARGON2_WRAPPED_LEN;

    fn header(&self) -> &SlotHeader {
        &self.aad.header
    }

    fn from_parts(header: SlotHeader, body: &[u8]) -> Result<Self> {
        if body.len() != ARGON2_SLOT_BODY_LEN {
            return Err(Error::InvalidSlotLen {
                expected: ARGON2_SLOT_BODY_LEN,
                actual: body.len(),
            });
        }

        let wrapped_len = u16::from_be_bytes([body[52], body[53]]) as usize;
        if wrapped_len != ARGON2_WRAPPED_LEN {
            return Err(Error::InvalidWrappedLen(wrapped_len));
        }

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&body[0..16]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&body[28..52]);
        let mut wrapped = [0u8; ARGON2_WRAPPED_LEN];
        wrapped.copy_from_slice(&body[54..102]);

        Ok(Self {
            aad: Argon2SlotAad {
                header,
                nonce,
                salt,
                params: Argon2Params {
                    m_cost: Self::read_u32(body, 16),
                    t_cost: Self::read_u32(body, 20),
                    p_cost: Self::read_u32(body, 24),
                },
            },
            wrapped,
        })
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = [0u8; ARGON2_SLOT_LEN];
        bytes[0..12].copy_from_slice(&self.aad.header.to_bytes());
        bytes[12..28].copy_from_slice(&self.aad.salt);
        bytes[28..32].copy_from_slice(&self.aad.params.m_cost.to_be_bytes());
        bytes[32..36].copy_from_slice(&self.aad.params.t_cost.to_be_bytes());
        bytes[36..40].copy_from_slice(&self.aad.params.p_cost.to_be_bytes());
        bytes[40..64].copy_from_slice(&self.aad.nonce);
        bytes[64..66].copy_from_slice(&(ARGON2_WRAPPED_LEN as u16).to_be_bytes());
        bytes[66..].copy_from_slice(&self.wrapped);
        bytes.to_vec()
    }

    fn unwrap(&self, key: SecretBuf) -> Result<SecretBuf> {
        let derived_wrap_key =
            Self::derive_slot_wrap_key(&key, &self.aad).map_err(|_| Error::AuthFailed)?;
        let aad = self.aad.to_bytes();
        let plaintext =
            decrypt_xchacha20_poly1305(&derived_wrap_key, &self.aad.nonce, &aad, &self.wrapped)?;

        // Authenticate the AAD before rejecting a mismatched slot type so
        // tampering with `slot_type` reports AuthFailed like any other AAD change.
        if self.aad.header.slot_type() != ARGON2_SLOT_TYPE {
            return Err(Error::UnsupportedSlotType(self.aad.header.slot_type()));
        }
        if plaintext.len() != ARGON2_KEY_LEN {
            return Err(Error::AuthFailed);
        }

        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ARGON2_KEY_LEN, ARGON2_SLOT_AAD_LEN, ARGON2_SLOT_BODY_LEN, ARGON2_SLOT_LEN,
        ARGON2_SLOT_TYPE, ARGON2_WRAPPED_LEN, Argon2Params, Argon2Slot, Argon2SlotAad,
    };
    use crate::error::{Error, Result};
    use crate::secret::{SecretBuf, SecretBytes};
    use crate::slot::{SLOT_HEADER_LEN, Slot, SlotHeader, slot_body_len};

    fn secret_buf(bytes: &[u8]) -> SecretBuf {
        let mut buf = SecretBuf::with_capacity(bytes.len());
        buf.append(bytes).expect("test secret fits");
        buf
    }

    fn test_password() -> SecretBuf {
        secret_buf(b"correct horse battery staple")
    }

    fn test_header() -> SlotHeader {
        SlotHeader::new(1, ARGON2_SLOT_TYPE, 0, 1)
    }

    fn test_aad() -> Argon2SlotAad {
        Argon2SlotAad {
            header: test_header(),
            nonce: [0x50; 24],
            salt: [0x40; 16],
            params: Argon2Params {
                m_cost: 64,
                t_cost: 2,
                p_cost: 2,
            },
        }
    }

    fn test_root_key() -> SecretBytes<32> {
        SecretBytes::<32>::new([0x22; 32])
    }

    fn test_slot() -> Argon2Slot {
        Argon2Slot::new(test_password(), test_root_key(), test_aad()).expect("create slot")
    }

    fn decode_argon2(bytes: &[u8]) -> Result<Argon2Slot> {
        let header = SlotHeader::from_bytes(bytes)?;
        let body_len = slot_body_len(header.slot_type())?;
        let total_len = SLOT_HEADER_LEN + body_len;
        if bytes.len() != total_len {
            return Err(Error::InvalidSlotLen {
                expected: total_len,
                actual: bytes.len(),
            });
        }
        Argon2Slot::from_parts(header, &bytes[SLOT_HEADER_LEN..])
    }

    fn assert_auth_failed(slot: &Argon2Slot, label: &str) {
        let err = match slot.unwrap(test_password()) {
            Ok(_) => panic!("tampered {label} must fail authentication"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::AuthFailed),
            "unexpected error for tampered {label}: {err:?}"
        );
    }

    fn assert_auth_failed_bytes(bytes: &[u8], label: &str) {
        let slot = decode_argon2(bytes).expect("tampered slot must parse");
        assert_auth_failed(&slot, label);
    }

    #[test]
    fn module_doc_matches_re_wrapping_invariant() {
        let doc_header: String = include_str!("argon2.rs")
            .lines()
            .take_while(|line| !line.starts_with("use "))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            doc_header.contains("requires re-wrapping every slot"),
            "module doc must state the keystore re-wrapping invariant"
        );
        assert!(
            doc_header.contains("slot header"),
            "module doc must mention the fixed slot header"
        );
    }

    #[test]
    fn slot_aad_layout_is_64_bytes_with_header_prefix_and_be_fields() {
        let aad = Argon2SlotAad {
            header: SlotHeader::new(0x0102_0304_0506_0708, ARGON2_SLOT_TYPE, 2, 3),
            nonce: [0x50; 24],
            salt: [0x40; 16],
            params: Argon2Params {
                m_cost: 0x0001_0000,
                t_cost: 3,
                p_cost: 4,
            },
        };

        let bytes = aad.to_bytes();
        assert_eq!(bytes.len(), ARGON2_SLOT_AAD_LEN);
        assert_eq!(ARGON2_SLOT_AAD_LEN, 64);
        assert_eq!(&bytes[0..12], &aad.header.to_bytes());
        assert_eq!(&bytes[12..36], &aad.nonce);
        assert_eq!(&bytes[36..52], &aad.salt);
        assert_eq!(&bytes[52..56], &aad.params.m_cost.to_be_bytes());
        assert_eq!(&bytes[56..60], &aad.params.t_cost.to_be_bytes());
        assert_eq!(&bytes[60..64], &aad.params.p_cost.to_be_bytes());
    }

    #[test]
    fn slot_codec_round_trip_is_114_bytes() {
        let aad = test_aad();
        let root_key = test_root_key();
        let slot = Argon2Slot::new(test_password(), test_root_key(), aad).expect("create slot");

        let bytes = slot.to_bytes();
        assert_eq!(bytes.len(), ARGON2_SLOT_LEN);
        assert_eq!(ARGON2_SLOT_LEN, 114);
        assert_eq!(ARGON2_SLOT_BODY_LEN, 102);
        assert_eq!(&bytes[0..12], &aad.header.to_bytes());
        assert_eq!(&bytes[12..28], &aad.salt);
        assert_eq!(&bytes[28..32], &aad.params.m_cost.to_be_bytes());
        assert_eq!(&bytes[32..36], &aad.params.t_cost.to_be_bytes());
        assert_eq!(&bytes[36..40], &aad.params.p_cost.to_be_bytes());
        assert_eq!(&bytes[40..64], &aad.nonce);
        assert_eq!(&bytes[64..66], &(ARGON2_WRAPPED_LEN as u16).to_be_bytes());
        assert_eq!(ARGON2_WRAPPED_LEN, 48);
        assert_ne!(&bytes[66..], root_key.as_bytes());

        let parsed = decode_argon2(&bytes).expect("parse slot");
        assert_eq!(parsed.aad(), &aad);
        assert_eq!(parsed.header(), &aad.header);
        assert_eq!(parsed.to_bytes(), bytes);

        let recovered = parsed.unwrap(test_password()).expect("unwrap root key");
        assert_eq!(recovered.as_slice(), root_key.as_bytes());
        assert_eq!(recovered.len(), ARGON2_KEY_LEN);
    }

    #[test]
    fn unsupported_slot_type_is_rejected_with_unsupported_slot_type() {
        let mut aad = test_aad();
        aad.header = SlotHeader::new(1, 0x02, 0, 1);

        let err = match Argon2Slot::new(test_password(), test_root_key(), aad) {
            Ok(_) => panic!("unsupported slot_type must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::UnsupportedSlotType(0x02)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn decode_rejects_wrong_slot_len() {
        for len in [0usize, 1, 11, 113, 115, u16::MAX as usize] {
            let mut bytes = vec![0u8; len];
            if len >= 12 {
                bytes[0] = 0x01;
                bytes[9] = ARGON2_SLOT_TYPE;
            }
            let err = match decode_argon2(&bytes) {
                Ok(_) => panic!("slot len={len} must be rejected"),
                Err(err) => err,
            };
            let expected = if len < 12 { 12 } else { ARGON2_SLOT_LEN };
            assert!(
                matches!(
                    err,
                    Error::InvalidSlotLen { expected: exp, actual }
                        if exp == expected && actual == len
                ),
                "unexpected error for slot len={len}: {err:?}"
            );
        }

        let header = test_header();
        for len in [0usize, 1, 101, 103] {
            let err = match Argon2Slot::from_parts(header, &vec![0u8; len]) {
                Ok(_) => panic!("body len={len} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(
                    err,
                    Error::InvalidSlotLen { expected, actual }
                        if expected == ARGON2_SLOT_BODY_LEN && actual == len
                ),
                "unexpected error for body len={len}: {err:?}"
            );
        }
    }

    #[test]
    fn wrapped_len_not_48_is_a_hard_error() {
        let bytes = test_slot().to_bytes();

        for len in [0u16, 1, 47, 49, 64, u16::MAX] {
            let mut tampered = bytes.clone();
            tampered[64..66].copy_from_slice(&len.to_be_bytes());
            let err = match decode_argon2(&tampered) {
                Ok(_) => panic!("wrapped_len={len} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::InvalidWrappedLen(actual) if actual == len as usize),
                "unexpected error for wrapped_len={len}: {err:?}"
            );
        }
    }

    #[test]
    fn tampering_every_slot_aad_component_maps_to_auth_failed() {
        let bytes = test_slot().to_bytes();

        for (label, offset) in [
            ("m_cost", 31usize),
            ("t_cost", 35),
            ("p_cost", 39),
            ("slot_index", 10),
            ("slot_count", 11),
        ] {
            let mut tampered = bytes.clone();
            tampered[offset] ^= 0x01;
            assert_auth_failed_bytes(&tampered, label);
        }

        for i in 1..9 {
            let mut tampered = bytes.clone();
            tampered[i] ^= 0x01;
            assert_auth_failed_bytes(&tampered, &format!("revision[{}]", i - 1));
        }
        for i in 40..64 {
            let mut tampered = bytes.clone();
            tampered[i] ^= 0x01;
            assert_auth_failed_bytes(&tampered, &format!("nonce[{}]", i - 40));
        }
        for i in 12..28 {
            let mut tampered = bytes.clone();
            tampered[i] ^= 0x01;
            assert_auth_failed_bytes(&tampered, &format!("salt[{}]", i - 12));
        }
        // The canonical pipeline rejects an unknown slot_type at
        // `slot_body_len`; `from_parts` still authenticates the header byte.
        for slot_type in [0x00, 0x02, 0x03, 0xff] {
            let mut tampered = bytes.clone();
            tampered[9] = slot_type;
            let header = SlotHeader::from_bytes(&tampered).expect("header");
            let slot =
                Argon2Slot::from_parts(header, &tampered[12..]).expect("parse tampered slot");
            let err = match slot.unwrap(test_password()) {
                Ok(_) => panic!("slot_type={slot_type} must fail authentication"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::AuthFailed),
                "unexpected error for slot_type={slot_type}: {err:?}"
            );
        }
    }

    #[test]
    fn tampered_version_maps_to_unsupported_version() {
        let bytes = test_slot().to_bytes();
        for version in [0x00, 0x02, 0xff] {
            let mut tampered = bytes.clone();
            tampered[0] = version;
            let err = match decode_argon2(&tampered) {
                Ok(_) => panic!("version {version:#04x} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::UnsupportedVersion(rejected) if rejected == version),
                "unexpected error for version {version:#04x}: {err:?}"
            );
        }
    }

    #[test]
    fn tampering_any_wrapped_root_key_or_wrong_password_fails_authentication() {
        let bytes = test_slot().to_bytes();

        for i in 66..114 {
            let mut tampered = bytes.clone();
            tampered[i] ^= 0x80;
            assert_auth_failed_bytes(&tampered, &format!("wrapped[{}]", i - 66));
        }

        let slot = decode_argon2(&bytes).expect("parse slot");
        let err = match slot.unwrap(secret_buf(b"wrong password")) {
            Ok(_) => panic!("wrong password must fail authentication"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::AuthFailed),
            "unexpected error for wrong password: {err:?}"
        );
    }
}
