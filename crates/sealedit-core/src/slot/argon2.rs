//! v1 Argon2 password slot.
//!
//! A slot is self-contained: its AAD covers only slot-local fields, so adding
//! or removing slots does not affect the AAD or tag of any other slot.
//!
//! Complete slot flow:
//! `password -> Argon2id(PK) -> HKDF(wrap_key) -> XChaCha20-Poly1305 -> SecretBytes<32>`.

use crate::error::{Error, Result};
use crate::hkdf::derive_wrap_key;
use crate::kdf::derive_password_key;
use crate::secret::{SecretBuf, SecretBytes};
use crate::slot::Slot;
use crate::xchacha::{decrypt_xchacha20_poly1305, encrypt_xchacha20_poly1305};

/// Length of the v1 Argon2 slot AAD in bytes.
pub const ARGON2_SLOT_AAD_LEN: usize = 54;

/// Length of the frozen v1 Argon2 slot encoding in bytes.
pub const ARGON2_SLOT_LEN: usize = 104;

/// Length of the unwrapped Argon2 slot key in bytes.
pub const ARGON2_KEY_LEN: usize = 32;

/// Slot wrapping algorithm id for XChaCha20-Poly1305.
pub const SLOT_ALGO_XCHACHA20_POLY1305_ID: u8 = 0x01;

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

/// Fixed slot-local fields bound into the 54-byte v1 Argon2 slot AAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2SlotAad {
    /// Slot kind byte.
    pub slot_type: u8,
    /// 24-byte slot nonce.
    pub nonce: [u8; 24],
    /// 16-byte KDF salt.
    pub salt: [u8; 16],
    /// Argon2id KDF cost parameters.
    pub params: Argon2Params,
    /// Slot wrapping algorithm id.
    pub algo_id: u8,
}

impl Argon2SlotAad {
    /// Encode the slot AAD as the frozen 54-byte v1 sequence.
    pub fn to_bytes(&self) -> [u8; ARGON2_SLOT_AAD_LEN] {
        let mut aad = [0u8; ARGON2_SLOT_AAD_LEN];
        aad[0] = self.slot_type;
        aad[1..25].copy_from_slice(&self.nonce);
        aad[25..41].copy_from_slice(&self.salt);
        aad[41..45].copy_from_slice(&self.params.m_cost.to_be_bytes());
        aad[45..49].copy_from_slice(&self.params.t_cost.to_be_bytes());
        aad[49..53].copy_from_slice(&self.params.p_cost.to_be_bytes());
        aad[53] = self.algo_id;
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
        if aad.algo_id != SLOT_ALGO_XCHACHA20_POLY1305_ID {
            return Err(Error::UnsupportedAead(aad.algo_id));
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
        Ok(derive_wrap_key(&pk, &aad.salt, aad.slot_type))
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
    const ALGO_ID: u8 = SLOT_ALGO_XCHACHA20_POLY1305_ID;
    const SLOT_LEN: usize = ARGON2_SLOT_LEN;
    const KEY_LEN: usize = ARGON2_KEY_LEN;
    const WRAPPED_LEN: usize = ARGON2_WRAPPED_LEN;

    type SlotBytes = [u8; ARGON2_SLOT_LEN];
    type Key = SecretBytes<ARGON2_KEY_LEN>;

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::SLOT_LEN {
            return Err(Error::InvalidSlotLen {
                expected: Self::SLOT_LEN,
                actual: bytes.len(),
            });
        }

        let wrapped_len = u16::from_be_bytes([bytes[54], bytes[55]]) as usize;
        if wrapped_len != ARGON2_WRAPPED_LEN {
            return Err(Error::InvalidWrappedLen(wrapped_len));
        }

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bytes[1..17]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&bytes[29..53]);
        let mut wrapped = [0u8; ARGON2_WRAPPED_LEN];
        wrapped.copy_from_slice(&bytes[56..104]);

        Ok(Self {
            aad: Argon2SlotAad {
                slot_type: bytes[0],
                nonce,
                salt,
                params: Argon2Params {
                    m_cost: Self::read_u32(bytes, 17),
                    t_cost: Self::read_u32(bytes, 21),
                    p_cost: Self::read_u32(bytes, 25),
                },
                algo_id: bytes[53],
            },
            wrapped,
        })
    }

    fn to_bytes(&self) -> Self::SlotBytes {
        let mut bytes = [0u8; ARGON2_SLOT_LEN];
        bytes[0] = self.aad.slot_type;
        bytes[1..17].copy_from_slice(&self.aad.salt);
        bytes[17..21].copy_from_slice(&self.aad.params.m_cost.to_be_bytes());
        bytes[21..25].copy_from_slice(&self.aad.params.t_cost.to_be_bytes());
        bytes[25..29].copy_from_slice(&self.aad.params.p_cost.to_be_bytes());
        bytes[29..53].copy_from_slice(&self.aad.nonce);
        bytes[53] = self.aad.algo_id;
        bytes[54..56].copy_from_slice(&(ARGON2_WRAPPED_LEN as u16).to_be_bytes());
        bytes[56..].copy_from_slice(&self.wrapped);
        bytes
    }

    fn unwrap(&self, key: SecretBuf) -> Result<Self::Key> {
        let derived_wrap_key =
            Self::derive_slot_wrap_key(&key, &self.aad).map_err(|_| Error::AuthFailed)?;
        let aad = self.aad.to_bytes();
        let plaintext =
            decrypt_xchacha20_poly1305(&derived_wrap_key, &self.aad.nonce, &aad, &self.wrapped)?;

        // Authenticate the AAD before rejecting a mismatched algorithm id so
        // tampering with `algo_id` reports AuthFailed like any other AAD change.
        if self.aad.algo_id != SLOT_ALGO_XCHACHA20_POLY1305_ID {
            return Err(Error::UnsupportedAead(self.aad.algo_id));
        }
        if plaintext.len() != ARGON2_KEY_LEN {
            return Err(Error::AuthFailed);
        }

        let mut root_key = SecretBytes::<ARGON2_KEY_LEN>::zeroed();
        root_key
            .as_mut_bytes()
            .copy_from_slice(plaintext.as_slice());
        Ok(root_key)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ARGON2_KEY_LEN, ARGON2_SLOT_AAD_LEN, ARGON2_SLOT_LEN, ARGON2_WRAPPED_LEN, Argon2Params,
        Argon2Slot, Argon2SlotAad, SLOT_ALGO_XCHACHA20_POLY1305_ID,
    };
    use crate::error::Error;
    use crate::secret::{SecretBuf, SecretBytes};
    use crate::slot::Slot;

    fn secret_buf(bytes: &[u8]) -> SecretBuf {
        let mut buf = SecretBuf::with_capacity(bytes.len());
        buf.append(bytes).expect("test secret fits");
        buf
    }

    fn test_password() -> SecretBuf {
        secret_buf(b"correct horse battery staple")
    }

    fn test_aad() -> Argon2SlotAad {
        Argon2SlotAad {
            slot_type: 0x01,
            nonce: [0x50; 24],
            salt: [0x40; 16],
            params: Argon2Params {
                m_cost: 64,
                t_cost: 2,
                p_cost: 2,
            },
            algo_id: SLOT_ALGO_XCHACHA20_POLY1305_ID,
        }
    }

    fn test_root_key() -> SecretBytes<32> {
        SecretBytes::<32>::new([0x22; 32])
    }

    fn test_slot() -> Argon2Slot {
        Argon2Slot::new(test_password(), test_root_key(), test_aad()).expect("create slot")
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
        let slot = Argon2Slot::from_bytes(bytes).expect("tampered slot must parse");
        assert_auth_failed(&slot, label);
    }

    #[test]
    fn slot_aad_layout_is_54_bytes_with_big_endian_fields() {
        let aad = Argon2SlotAad {
            slot_type: 0x02,
            nonce: [0x50; 24],
            salt: [0x40; 16],
            params: Argon2Params {
                m_cost: 0x0001_0000,
                t_cost: 3,
                p_cost: 4,
            },
            algo_id: 0x01,
        };

        let bytes = aad.to_bytes();
        assert_eq!(bytes.len(), ARGON2_SLOT_AAD_LEN);
        assert_eq!(ARGON2_SLOT_AAD_LEN, 54);
        assert_eq!(bytes[0], aad.slot_type);
        assert_eq!(&bytes[1..25], &aad.nonce);
        assert_eq!(&bytes[25..41], &aad.salt);
        assert_eq!(&bytes[41..45], &aad.params.m_cost.to_be_bytes());
        assert_eq!(&bytes[45..49], &aad.params.t_cost.to_be_bytes());
        assert_eq!(&bytes[49..53], &aad.params.p_cost.to_be_bytes());
        assert_eq!(bytes[53], aad.algo_id);
    }

    #[test]
    fn slot_codec_round_trip_is_104_bytes() {
        let aad = test_aad();
        let root_key = test_root_key();
        let slot = Argon2Slot::new(test_password(), test_root_key(), aad).expect("create slot");

        let bytes = slot.to_bytes();
        assert_eq!(bytes.len(), ARGON2_SLOT_LEN);
        assert_eq!(ARGON2_SLOT_LEN, 104);
        assert_eq!(bytes[0], aad.slot_type);
        assert_eq!(&bytes[1..17], &aad.salt);
        assert_eq!(&bytes[17..21], &aad.params.m_cost.to_be_bytes());
        assert_eq!(&bytes[21..25], &aad.params.t_cost.to_be_bytes());
        assert_eq!(&bytes[25..29], &aad.params.p_cost.to_be_bytes());
        assert_eq!(&bytes[29..53], &aad.nonce);
        assert_eq!(bytes[53], aad.algo_id);
        assert_eq!(&bytes[54..56], &(ARGON2_WRAPPED_LEN as u16).to_be_bytes());
        assert_eq!(ARGON2_WRAPPED_LEN, 48);
        assert_ne!(&bytes[56..], root_key.as_bytes());

        let parsed = Argon2Slot::from_bytes(&bytes).expect("parse slot");
        assert_eq!(parsed.aad(), &aad);
        assert_eq!(parsed.to_bytes(), bytes);

        let recovered = parsed.unwrap(test_password()).expect("unwrap root key");
        assert_eq!(recovered.as_bytes(), root_key.as_bytes());
        assert_eq!(recovered.as_bytes().len(), ARGON2_KEY_LEN);
    }

    #[test]
    fn unsupported_slot_algo_id_is_rejected_with_unsupported_aead() {
        let mut aad = test_aad();
        aad.algo_id = 0x02;

        let err = match Argon2Slot::new(test_password(), test_root_key(), aad) {
            Ok(_) => panic!("unsupported slot algo_id must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::UnsupportedAead(0x02)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn from_bytes_rejects_wrong_slot_len() {
        for len in [0usize, 1, 47, 49, 103, 105, u16::MAX as usize] {
            let bytes = vec![0u8; len];
            let err = match Argon2Slot::from_bytes(&bytes) {
                Ok(_) => panic!("slot len={len} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(
                    err,
                    Error::InvalidSlotLen { expected, actual }
                        if expected == ARGON2_SLOT_LEN && actual == len
                ),
                "unexpected error for slot len={len}: {err:?}"
            );
        }
    }

    #[test]
    fn wrapped_len_not_48_is_a_hard_error() {
        let bytes = test_slot().to_bytes();

        for len in [0u16, 1, 47, 49, 64, u16::MAX] {
            let mut tampered = bytes;
            tampered[54..56].copy_from_slice(&len.to_be_bytes());
            let err = match Argon2Slot::from_bytes(&tampered) {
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
            ("slot_type", 0usize),
            ("m_cost", 20),
            ("t_cost", 24),
            ("p_cost", 28),
        ] {
            let mut tampered = bytes;
            tampered[offset] ^= 0x01;
            assert_auth_failed_bytes(&tampered, label);
        }

        for i in 29..53 {
            let mut tampered = bytes;
            tampered[i] ^= 0x01;
            assert_auth_failed_bytes(&tampered, &format!("nonce[{}]", i - 29));
        }
        for i in 1..17 {
            let mut tampered = bytes;
            tampered[i] ^= 0x01;
            assert_auth_failed_bytes(&tampered, &format!("salt[{}]", i - 1));
        }
        for algo_id in [0x00, 0x02, 0x03, 0xff] {
            let mut tampered = bytes;
            tampered[53] = algo_id;
            assert_auth_failed_bytes(&tampered, &format!("algo_id={algo_id}"));
        }
    }

    #[test]
    fn tampering_any_wrapped_root_key_or_wrong_password_fails_authentication() {
        let bytes = test_slot().to_bytes();

        for i in 56..104 {
            let mut tampered = bytes;
            tampered[i] ^= 0x80;
            assert_auth_failed_bytes(&tampered, &format!("wrapped[{}]", i - 56));
        }

        let slot = Argon2Slot::from_bytes(&bytes).expect("parse slot");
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
