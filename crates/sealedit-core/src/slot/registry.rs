//! Slot algorithm registry keyed by the fixed header's `slot_type`.
//!
//! Canonical decode pipeline:
//! `SlotHeader::from_bytes` -> `slot_body_len(header.slot_type())` ->
//! `RegistrySlot::from_parts(header, body)`.

use crate::error::{Error, Result};
use crate::secret::SecretBuf;
use crate::slot::header::{SLOT_HEADER_LEN, SlotHeader};
use crate::slot::{Argon2Slot, Slot};

/// Generate the slot registry from `Variant => Backend` pairs.
macro_rules! registry_slot {
    ($($variant:ident => $backend:ty),+ $(,)?) => {
        /// Slot implementation selected by its header `slot_type`.
        pub enum RegistrySlot {
            $($variant($backend),)+
        }

        /// Length of the body following the fixed header for `slot_type`.
        ///
        /// Unknown ids are rejected with [`Error::UnsupportedSlotType`].
        pub fn slot_body_len(slot_type: u8) -> Result<usize> {
            match slot_type {
                $(
                    <$backend as Slot>::SLOT_TYPE => {
                        Ok(<$backend as Slot>::SLOT_LEN - SLOT_HEADER_LEN)
                    }
                )+
                _ => Err(Error::UnsupportedSlotType(slot_type)),
            }
        }

        impl Slot for RegistrySlot {
            // A registry value dispatches multiple slot schemes; call the
            // runtime accessors for the selected scheme's values.
            const SLOT_TYPE: u8 = 0;
            const SLOT_LEN: usize = 0;
            const KEY_LEN: usize = 0;
            const WRAPPED_LEN: usize = 0;

            fn slot_type(&self) -> u8 {
                match self {
                    $(Self::$variant(slot) => slot.slot_type(),)+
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

            fn header(&self) -> &SlotHeader {
                match self {
                    $(Self::$variant(slot) => slot.header(),)+
                }
            }

            fn from_parts(header: SlotHeader, body: &[u8]) -> Result<Self> {
                match header.slot_type() {
                    $(
                        <$backend as Slot>::SLOT_TYPE => {
                            Ok(RegistrySlot::$variant(<$backend as Slot>::from_parts(
                                header, body,
                            )?))
                        }
                    )+
                    _ => Err(Error::UnsupportedSlotType(header.slot_type())),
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
    };
}

registry_slot! {
    Argon2 => Argon2Slot,
}

#[cfg(test)]
mod tests {
    use super::{RegistrySlot, slot_body_len};
    use crate::error::Error;
    use crate::secret::{SecretBuf, SecretBytes};
    use crate::slot::argon2::{
        ARGON2_KEY_LEN, ARGON2_SLOT_AAD_LEN, ARGON2_SLOT_BODY_LEN, ARGON2_SLOT_LEN,
        ARGON2_SLOT_TYPE, ARGON2_WRAPPED_LEN, Argon2Params, Argon2Slot, Argon2SlotAad,
    };
    use crate::slot::{SLOT_HEADER_LEN, Slot, SlotHeader};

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

    fn test_slot_bytes() -> Vec<u8> {
        test_slot().to_bytes()
    }

    #[test]
    fn slot_body_len_matches_registered_backend() {
        assert_eq!(
            slot_body_len(ARGON2_SLOT_TYPE).expect("registered slot_type"),
            ARGON2_SLOT_BODY_LEN
        );
        assert_eq!(ARGON2_SLOT_BODY_LEN, 102);
    }

    #[test]
    fn slot_body_len_rejects_unknown_slot_type() {
        for id in [0x00, 0x02, 0x03, 0xff] {
            let err = match slot_body_len(id) {
                Ok(_) => panic!("slot_type {id:#04x} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::UnsupportedSlotType(rejected) if rejected == id),
                "unexpected error for slot_type {id:#04x}: {err:?}"
            );
        }
    }

    #[test]
    fn registry_dispatches_argon2_round_trip() {
        let bytes = test_slot_bytes();
        let header = SlotHeader::from_bytes(&bytes).expect("decode header first");
        let body_len = slot_body_len(header.slot_type()).expect("registered slot_type");
        let slot =
            RegistrySlot::from_parts(header, &bytes[SLOT_HEADER_LEN..SLOT_HEADER_LEN + body_len])
                .expect("parse registered slot");

        assert_eq!(slot.header(), &test_header());
        assert_eq!(slot.slot_type(), ARGON2_SLOT_TYPE);
        assert_eq!(slot.slot_len(), ARGON2_SLOT_LEN);
        assert_eq!(slot.key_len(), ARGON2_KEY_LEN);
        assert_eq!(slot.wrapped_len(), ARGON2_WRAPPED_LEN);
        assert_eq!(slot.to_bytes(), bytes);

        let recovered = slot.unwrap(test_password()).expect("unwrap root key");
        assert_eq!(recovered.as_slice(), test_root_key().as_bytes());
        assert_eq!(recovered.len(), ARGON2_KEY_LEN);
    }

    #[test]
    fn registry_from_parts_dispatches_and_rejects_unknown() {
        let bytes = test_slot_bytes();
        let header = SlotHeader::from_bytes(&bytes).expect("decode header first");
        let slot = RegistrySlot::from_parts(header, &bytes[12..]).expect("registered slot_type");
        assert_eq!(slot.to_bytes(), bytes);

        for id in [0x00, 0x02, 0x03, 0xff] {
            let header = SlotHeader::new(1, id, 0, 1);
            let err = match RegistrySlot::from_parts(header, &bytes[12..]) {
                Ok(_) => panic!("slot_type {id:#04x} must be rejected"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::UnsupportedSlotType(rejected) if rejected == id),
                "unexpected error for slot_type {id:#04x}: {err:?}"
            );
        }
    }

    #[test]
    fn canonical_decode_pipeline_uses_slot_body_len() {
        let bytes = test_slot_bytes();
        let header = SlotHeader::from_bytes(&bytes).expect("decode header first");
        let body_len = slot_body_len(header.slot_type()).expect("registered slot_type");
        assert_eq!(body_len + SLOT_HEADER_LEN, ARGON2_SLOT_LEN);

        let slot =
            RegistrySlot::from_parts(header, &bytes[SLOT_HEADER_LEN..]).expect("decode slot");
        assert_eq!(slot.to_bytes(), bytes);
        assert_eq!(ARGON2_SLOT_AAD_LEN, 64);

        let mut long = bytes.clone();
        long.extend_from_slice(&[0xaa; 8]);
        let header = SlotHeader::from_bytes(&long).expect("decode header with trailing bytes");
        let body_len = slot_body_len(header.slot_type()).expect("registered slot_type");
        let total_len = SLOT_HEADER_LEN + body_len;
        let slot = RegistrySlot::from_parts(header, &long[SLOT_HEADER_LEN..total_len])
            .expect("decode prefix");
        assert_eq!(slot.to_bytes(), bytes);

        let err = match RegistrySlot::from_parts(header, &bytes[SLOT_HEADER_LEN..100]) {
            Ok(_) => panic!("truncated body must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                Error::InvalidSlotLen {
                    expected: 102,
                    actual: 88
                }
            ),
            "unexpected error for truncated body: {err:?}"
        );

        assert!(matches!(
            SlotHeader::from_bytes(&bytes[..11]),
            Err(Error::InvalidSlotLen {
                expected: 12,
                actual: 11
            })
        ));

        let mut bad_version = bytes.clone();
        bad_version[0] = 0x02;
        assert!(matches!(
            SlotHeader::from_bytes(&bad_version),
            Err(Error::UnsupportedVersion(0x02))
        ));
    }
}
