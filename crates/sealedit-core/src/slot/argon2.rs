//! v1 Argon2 password slot.
//!
//! Complete slot flow:
//! `password -> Argon2id(PK) -> HKDF(wrap_key) -> XChaCha20-Poly1305 -> RootKey`.

use crate::error::{Error, Result};
use crate::hkdf::derive_wrap_key;
use crate::kdf::derive_password_key;
use crate::secret::SecretBytes32;
use crate::secret::key::RootKey;
use crate::secret::password::Password;
use crate::slot::Slot;
use crate::xchacha::{decrypt_xchacha20_poly1305, encrypt_xchacha20_poly1305};

/// Length of the v1 Argon2 slot AAD in bytes.
pub const ARGON2_SLOT_AAD_LEN: usize = 65;

/// Slot wrapping algorithm id for XChaCha20-Poly1305.
pub const SLOT_ALGO_XCHACHA20_POLY1305_ID: u8 = 0x01;

/// Length of `wrapped_root_key`: 32-byte key plus 16-byte tag.
pub const ARGON2_WRAPPED_ROOT_KEY_LEN: usize = 48;

const ROOT_KEY_LEN: usize = 32;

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

/// Fixed fields bound into the 65-byte v1 Argon2 slot AAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2SlotAad {
    /// Keystore format version.
    pub version: u8,
    /// Zero-based position of this slot in the keystore.
    pub slot_index: u8,
    /// Slot kind byte.
    pub slot_type: u8,
    /// 24-byte slot nonce.
    pub nonce: [u8; 24],
    /// 16-byte KDF salt.
    pub salt: [u8; 16],
    /// Argon2id KDF cost parameters.
    pub params: Argon2Params,
    /// Number of slots in the keystore.
    pub slot_count: u8,
    /// Slot wrapping algorithm id.
    pub algo_id: u8,
    /// Keystore revision.
    pub revision: u64,
}

impl Argon2SlotAad {
    /// Encode the slot AAD as the frozen 65-byte v1 sequence.
    pub fn to_bytes(&self) -> [u8; ARGON2_SLOT_AAD_LEN] {
        let mut aad = [0u8; ARGON2_SLOT_AAD_LEN];
        aad[0] = self.version;
        aad[1] = self.slot_index;
        aad[2] = self.slot_type;
        aad[3..27].copy_from_slice(&self.nonce);
        aad[27..43].copy_from_slice(&self.salt);
        aad[43..47].copy_from_slice(&self.params.m_cost.to_be_bytes());
        aad[47..51].copy_from_slice(&self.params.t_cost.to_be_bytes());
        aad[51..55].copy_from_slice(&self.params.p_cost.to_be_bytes());
        aad[55] = self.slot_count;
        aad[56] = self.algo_id;
        aad[57..65].copy_from_slice(&self.revision.to_be_bytes());
        aad
    }
}

/// Complete v1 Argon2id password slot.
pub struct Argon2Slot {
    password: Password,
    aad: Argon2SlotAad,
}

impl Argon2Slot {
    /// Build a slot from a password and its frozen v1 AAD metadata.
    pub fn new(password: Password, aad: Argon2SlotAad) -> Self {
        Self { password, aad }
    }

    /// Borrow the slot's AAD metadata.
    pub fn aad(&self) -> &Argon2SlotAad {
        &self.aad
    }

    /// Consume the slot and return its AAD metadata.
    pub fn into_aad(self) -> Argon2SlotAad {
        self.aad
    }

    fn derive_wrap_key(&self) -> Result<SecretBytes32> {
        let pk = derive_password_key(&self.password, &self.aad.salt, self.aad.params)?;
        Ok(derive_wrap_key(&pk, &self.aad.salt, self.aad.slot_type))
    }
}

impl Slot for Argon2Slot {
    fn algo_id(&self) -> u8 {
        self.aad.algo_id
    }

    fn wrapped_len(&self) -> usize {
        ARGON2_WRAPPED_ROOT_KEY_LEN
    }

    fn wrap_root_key(&self, root_key: &RootKey) -> Result<Vec<u8>> {
        if self.aad.algo_id != SLOT_ALGO_XCHACHA20_POLY1305_ID {
            return Err(Error::UnsupportedAead(self.aad.algo_id));
        }

        let derived_wrap_key = self.derive_wrap_key()?;
        let aad = self.aad.to_bytes();
        encrypt_xchacha20_poly1305(
            &derived_wrap_key,
            &self.aad.nonce,
            &aad,
            root_key.as_bytes(),
        )
    }

    fn unwrap_root_key(&self, wrapped_root_key: &[u8]) -> Result<RootKey> {
        if wrapped_root_key.len() != ARGON2_WRAPPED_ROOT_KEY_LEN {
            return Err(Error::InvalidWrappedLen(wrapped_root_key.len()));
        }

        let derived_wrap_key = self.derive_wrap_key().map_err(|_| Error::AuthFailed)?;
        let aad = self.aad.to_bytes();
        let plaintext =
            decrypt_xchacha20_poly1305(&derived_wrap_key, &self.aad.nonce, &aad, wrapped_root_key)?;

        // Authenticate the AAD before rejecting a mismatched algorithm id so
        // tampering with `algo_id` reports AuthFailed like any other AAD change.
        if self.aad.algo_id != SLOT_ALGO_XCHACHA20_POLY1305_ID {
            return Err(Error::UnsupportedAead(self.aad.algo_id));
        }
        if plaintext.len() != ROOT_KEY_LEN {
            return Err(Error::AuthFailed);
        }

        let mut root_key = SecretBytes32::zeroed();
        root_key
            .as_mut_bytes()
            .copy_from_slice(plaintext.as_slice());
        Ok(root_key)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ARGON2_SLOT_AAD_LEN, ARGON2_WRAPPED_ROOT_KEY_LEN, Argon2Params, Argon2Slot, Argon2SlotAad,
        SLOT_ALGO_XCHACHA20_POLY1305_ID,
    };
    use crate::error::Error;
    use crate::secret::SecretBytes32;
    use crate::secret::key::RootKey;
    use crate::secret::password::Password;
    use crate::slot::{unwrap_root_key, wrap_root_key};

    fn test_aad() -> Argon2SlotAad {
        Argon2SlotAad {
            version: 0x01,
            slot_index: 0x02,
            slot_type: 0x01,
            nonce: [0x50; 24],
            salt: [0x40; 16],
            params: Argon2Params {
                m_cost: 64,
                t_cost: 2,
                p_cost: 2,
            },
            slot_count: 3,
            algo_id: SLOT_ALGO_XCHACHA20_POLY1305_ID,
            revision: 1,
        }
    }

    fn test_slot() -> Argon2Slot {
        Argon2Slot::new(test_password(), test_aad())
    }

    fn test_password() -> Password {
        Password::new("correct horse battery staple".to_owned())
    }

    fn test_root_key() -> RootKey {
        SecretBytes32::new([0x22; 32])
    }

    fn assert_auth_failed(slot: &Argon2Slot, wrapped: &[u8], label: &str) {
        let err = match unwrap_root_key(slot, ARGON2_WRAPPED_ROOT_KEY_LEN, wrapped) {
            Ok(_) => panic!("tampered {label} must fail authentication"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::AuthFailed),
            "unexpected error for tampered {label}: {err:?}"
        );
    }

    fn assert_aad_auth_failed(aad: Argon2SlotAad, wrapped: &[u8], label: &str) {
        let slot = Argon2Slot::new(test_password(), aad);
        assert_auth_failed(&slot, wrapped, label);
    }

    #[test]
    fn slot_aad_layout_is_65_bytes_with_big_endian_fields() {
        let slot = Argon2SlotAad {
            version: 0x01,
            slot_index: 0x00,
            slot_type: 0x01,
            nonce: [0x50; 24],
            salt: [0x40; 16],
            params: Argon2Params {
                m_cost: 0x0001_0000,
                t_cost: 3,
                p_cost: 4,
            },
            slot_count: 2,
            algo_id: 0x01,
            revision: 1,
        };

        let aad = slot.to_bytes();
        assert_eq!(aad.len(), ARGON2_SLOT_AAD_LEN);
        assert_eq!(aad[0], slot.version);
        assert_eq!(aad[1], slot.slot_index);
        assert_eq!(aad[2], slot.slot_type);
        assert_eq!(&aad[3..27], &slot.nonce);
        assert_eq!(&aad[27..43], &slot.salt);
        assert_eq!(&aad[43..47], &slot.params.m_cost.to_be_bytes());
        assert_eq!(&aad[47..51], &slot.params.t_cost.to_be_bytes());
        assert_eq!(&aad[51..55], &slot.params.p_cost.to_be_bytes());
        assert_eq!(aad[55], slot.slot_count);
        assert_eq!(aad[56], slot.algo_id);
        assert_eq!(&aad[57..65], &slot.revision.to_be_bytes());
    }

    #[test]
    fn wrap_and_unwrap_root_key_round_trip_is_48_bytes() {
        let root_key = test_root_key();
        let slot = test_slot();

        let wrapped = wrap_root_key(&slot, &root_key).expect("wrap root key");
        assert_eq!(wrapped.len(), ARGON2_WRAPPED_ROOT_KEY_LEN);
        assert_ne!(&wrapped[..32], root_key.as_bytes());

        let recovered =
            unwrap_root_key(&slot, ARGON2_WRAPPED_ROOT_KEY_LEN, &wrapped).expect("unwrap root key");
        assert_eq!(recovered.as_bytes(), root_key.as_bytes());
    }

    #[test]
    fn unsupported_slot_algo_id_is_rejected_with_unsupported_aead() {
        let mut aad = test_aad();
        aad.algo_id = 0x02;
        let slot = Argon2Slot::new(test_password(), aad);

        let err = wrap_root_key(&slot, &test_root_key())
            .expect_err("unsupported slot algo_id must be rejected");
        assert!(
            matches!(err, Error::UnsupportedAead(0x02)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn wrapped_len_not_48_is_a_hard_error() {
        let slot = test_slot();
        let wrapped = wrap_root_key(&slot, &test_root_key()).expect("wrap root key");

        for len in [0usize, 1, 47, 49, 64, u16::MAX as usize] {
            let err = match unwrap_root_key(&slot, len, &wrapped) {
                Ok(_) => panic!("wrapped_len={len} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::InvalidWrappedLen(actual) if actual == len),
                "unexpected error for wrapped_len={len}: {err:?}"
            );
        }

        let short = &wrapped[..ARGON2_WRAPPED_ROOT_KEY_LEN - 1];
        let err = match unwrap_root_key(&slot, ARGON2_WRAPPED_ROOT_KEY_LEN, short) {
            Ok(_) => panic!("short wrapped_root_key must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, Error::InvalidWrappedLen(47)));

        let mut long = wrapped.clone();
        long.push(0);
        let err = match unwrap_root_key(&slot, ARGON2_WRAPPED_ROOT_KEY_LEN, &long) {
            Ok(_) => panic!("long wrapped_root_key must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, Error::InvalidWrappedLen(49)));
    }

    #[test]
    fn tampering_every_slot_aad_component_maps_to_auth_failed() {
        let slot = test_slot();
        let wrapped = wrap_root_key(&slot, &test_root_key()).expect("wrap root key");

        for (label, mutate) in [
            (
                "version",
                (|aad: &mut Argon2SlotAad| aad.version ^= 0x01) as fn(&mut Argon2SlotAad),
            ),
            ("slot_index", |aad| aad.slot_index ^= 0x01),
            ("slot_type", |aad| aad.slot_type ^= 0x01),
            ("slot_count", |aad| aad.slot_count ^= 0x01),
            ("m_cost", |aad| aad.params.m_cost ^= 0x01),
            ("t_cost", |aad| aad.params.t_cost ^= 0x01),
            ("p_cost", |aad| aad.params.p_cost ^= 0x01),
        ] {
            let mut aad = test_aad();
            mutate(&mut aad);
            assert_aad_auth_failed(aad, &wrapped, label);
        }

        for i in 0..24 {
            let mut aad = test_aad();
            aad.nonce[i] ^= 0x01;
            assert_aad_auth_failed(aad, &wrapped, &format!("nonce[{i}]"));
        }
        for i in 0..16 {
            let mut aad = test_aad();
            aad.salt[i] ^= 0x01;
            assert_aad_auth_failed(aad, &wrapped, &format!("salt[{i}]"));
        }
        for i in 0..8 {
            let mut bytes = test_aad().revision.to_be_bytes();
            bytes[i] ^= 0x01;
            let mut aad = test_aad();
            aad.revision = u64::from_be_bytes(bytes);
            assert_aad_auth_failed(aad, &wrapped, &format!("revision[{i}]"));
        }
        for algo_id in [0x00, 0x02, 0x03, 0xff] {
            let mut aad = test_aad();
            aad.algo_id = algo_id;
            assert_aad_auth_failed(aad, &wrapped, &format!("algo_id={algo_id}"));
        }
    }

    #[test]
    fn tampering_any_wrapped_root_key_or_wrong_password_fails_authentication() {
        let slot = test_slot();
        let wrapped = wrap_root_key(&slot, &test_root_key()).expect("wrap root key");

        for i in 0..ARGON2_WRAPPED_ROOT_KEY_LEN {
            let mut tampered = wrapped.clone();
            tampered[i] ^= 0x80;
            assert_auth_failed(&slot, &tampered, &format!("wrapped[{i}]"));
        }

        let wrong_password = Password::new("wrong password".to_owned());
        let wrong_slot = Argon2Slot::new(wrong_password, test_aad());
        assert_auth_failed(&wrong_slot, &wrapped, "wrong password");
    }
}
