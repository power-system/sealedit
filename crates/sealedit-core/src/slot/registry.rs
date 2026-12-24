//! Slot algorithm registry keyed by slot `algo_id`.

use crate::error::{Error, Result};
use crate::secret::SecretBuf;

use super::{Argon2Slot, Slot};

/// Generate the slot registry from `Variant => Backend` pairs.
macro_rules! registry_slot {
    ($($variant:ident => $backend:ty),+ $(,)?) => {
        /// Slot implementation selected by its `algo_id`.
        pub enum RegistrySlot {
            $($variant($backend),)+
        }

        impl Slot for RegistrySlot {
            // A registry value dispatches multiple slot algorithms; call the
            // runtime accessors for the selected algorithm's values.
            const ALGO_ID: u8 = 0;
            const SLOT_LEN: usize = 0;
            const KEY_LEN: usize = 0;
            const WRAPPED_LEN: usize = 0;

            fn algo_id(&self) -> u8 {
                match self {
                    $(Self::$variant(slot) => slot.algo_id(),)+
                }
            }

            fn slot_len(&self) -> usize {
                match self {
                    $(Self::$variant(slot) => slot.slot_len(),)+
                }
            }

            fn key_len(&self) -> usize {
                match self {
                    $(Self::$variant(slot) => slot.key_len(),)+
                }
            }

            fn wrapped_len(&self) -> usize {
                match self {
                    $(Self::$variant(slot) => slot.wrapped_len(),)+
                }
            }

            fn from_bytes(bytes: &[u8]) -> Result<Self> {
                let mut last_err = Error::UnsupportedAead(0);
                let mut unsupported = None;
                $(
                    match <$backend as Slot>::from_bytes(bytes) {
                        Ok(slot) => {
                            let id = slot.algo_id();
                            if id == <$backend as Slot>::ALGO_ID {
                                return Ok(Self::$variant(slot));
                            }
                            unsupported = Some(id);
                        }
                        Err(err) => last_err = err,
                    }
                )+
                if let Some(id) = unsupported {
                    Err(Error::UnsupportedAead(id))
                } else {
                    Err(last_err)
                }
            }

            fn to_bytes(&self) -> Vec<u8> {
                match self {
                    $(Self::$variant(slot) => slot.to_bytes(),)+
                }
            }

            fn unwrap(&self, key: SecretBuf) -> Result<SecretBuf> {
                match self {
                    $(Self::$variant(slot) => slot.unwrap(key),)+
                }
            }
        }

        /// Decode a slot `algo_id` and its encoded bytes into the matching slot.
        ///
        /// Unknown ids are rejected with [`Error::UnsupportedAead`], never guessed.
        pub fn slot_from_algo_id(algo_id: u8, bytes: &[u8]) -> Result<RegistrySlot> {
            match algo_id {
                $(
                    <$backend as Slot>::ALGO_ID => {
                        let slot = <$backend as Slot>::from_bytes(bytes)?;
                        if slot.algo_id() == algo_id {
                            Ok(RegistrySlot::$variant(slot))
                        } else {
                            Err(Error::UnsupportedAead(slot.algo_id()))
                        }
                    }
                )+
                _ => Err(Error::UnsupportedAead(algo_id)),
            }
        }

        /// Decode one slot from the start of `bytes`, returning the slot and the
        /// number of bytes consumed.
        ///
        /// Slot implementations own their encoded length; callers must not
        /// assume a fixed slot width.
        pub fn slot_from_prefix(bytes: &[u8]) -> Result<(RegistrySlot, usize)> {
            let mut last_err = Error::UnsupportedAead(0);
            let mut unsupported = None;
            $(
                let len = <$backend as Slot>::SLOT_LEN;
                if bytes.len() >= len {
                    match <$backend as Slot>::from_bytes(&bytes[..len]) {
                        Ok(slot) => {
                            let id = slot.algo_id();
                            if id == <$backend as Slot>::ALGO_ID {
                                return Ok((RegistrySlot::$variant(slot), len));
                            }
                            unsupported = Some(id);
                        }
                        Err(err) => last_err = err,
                    }
                } else {
                    last_err = Error::InvalidSlotLen {
                        expected: len,
                        actual: bytes.len(),
                    };
                }
            )+
            if let Some(id) = unsupported {
                Err(Error::UnsupportedAead(id))
            } else {
                Err(last_err)
            }
        }
    };
}

registry_slot! {
    Argon2 => Argon2Slot,
}

#[cfg(test)]
mod tests {
    use super::{RegistrySlot, slot_from_algo_id};
    use crate::error::Error;
    use crate::secret::{SecretBuf, SecretBytes};
    use crate::slot::Slot;
    use crate::slot::argon2::{
        ARGON2_KEY_LEN, ARGON2_SLOT_LEN, ARGON2_WRAPPED_LEN, Argon2Params, Argon2Slot,
        Argon2SlotAad, SLOT_ALGO_XCHACHA20_POLY1305_ID,
    };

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

    fn test_slot_bytes() -> Vec<u8> {
        test_slot().to_bytes()
    }

    #[test]
    fn registry_dispatches_argon2_round_trip() {
        let bytes = test_slot_bytes();
        let slot = RegistrySlot::from_bytes(&bytes).expect("parse registered slot");

        assert_eq!(slot.algo_id(), SLOT_ALGO_XCHACHA20_POLY1305_ID);
        assert_eq!(slot.slot_len(), ARGON2_SLOT_LEN);
        assert_eq!(slot.key_len(), ARGON2_KEY_LEN);
        assert_eq!(slot.wrapped_len(), ARGON2_WRAPPED_LEN);
        assert_eq!(slot.to_bytes(), bytes);

        let recovered = slot.unwrap(test_password()).expect("unwrap root key");
        assert_eq!(recovered.as_slice(), test_root_key().as_bytes());
        assert_eq!(recovered.len(), ARGON2_KEY_LEN);
    }

    #[test]
    fn registry_from_algo_id_dispatches_and_rejects_unknown() {
        let bytes = test_slot_bytes();
        let slot =
            slot_from_algo_id(SLOT_ALGO_XCHACHA20_POLY1305_ID, &bytes).expect("registered algo_id");
        assert_eq!(slot.to_bytes(), bytes);

        for id in [0x00, 0x02, 0x03, 0xff] {
            let err = match slot_from_algo_id(id, &bytes) {
                Ok(_) => panic!("algo_id {id:#04x} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::UnsupportedAead(rejected) if rejected == id),
                "unexpected error for algo_id {id:#04x}: {err:?}"
            );
        }
    }

    #[test]
    fn registry_rejects_unknown_algo_id_and_bad_lengths() {
        let mut bytes = test_slot_bytes();
        for id in [0x00, 0x02, 0x03, 0xff] {
            bytes[53] = id;
            let err = match RegistrySlot::from_bytes(&bytes) {
                Ok(_) => panic!("algo_id {id:#04x} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::UnsupportedAead(rejected) if rejected == id),
                "unexpected error for algo_id {id:#04x}: {err:?}"
            );
        }

        for len in [0usize, 1, 47, 49, 103, 105] {
            let short = vec![0u8; len];
            let err = match RegistrySlot::from_bytes(&short) {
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
}
