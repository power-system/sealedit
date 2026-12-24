//! Keystore header and slot container codec for the frozen v1 format.
//!
//! Keystore header layout (FORMAT.md section 3.1):
//! `magic(7) || version(1) || slot_count(1) || revision(8, BE)`.
//!
//! Each key slot is a fixed 104-byte v1 slot (FORMAT.md section 3.2).

use crate::error::{Error, Result};
use crate::slot::{RegistrySlot, SLOT_HEADER_LEN, Slot, SlotHeader, slot_body_len};

/// Magic bytes for the v1 keystore header: ASCII `SEALKEY`.
pub const KEYSTORE_HEADER_MAGIC: [u8; 7] = *b"SEALKEY";

/// The only supported v1 keystore format version byte.
pub const KEYSTORE_FORMAT_VERSION: u8 = 0x01;

/// Fixed length of the v1 keystore header in bytes.
pub const KEYSTORE_HEADER_LEN: usize = 17;

/// Parsed and validated v1 keystore header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeystoreHeader {
    slot_count: u8,
    revision: u64,
}

impl KeystoreHeader {
    /// Build a v1 keystore header from its fields.
    pub fn new(slot_count: u8, revision: u64) -> Self {
        Self {
            slot_count,
            revision,
        }
    }

    /// Parse and validate a complete keystore header from its canonical
    /// encoding.
    ///
    /// Unknown versions return [`Error::UnsupportedVersion`] and a truncated
    /// or overlong encoding returns [`Error::InvalidHeaderLen`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(Error::InvalidHeaderLen {
                expected: KEYSTORE_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[..KEYSTORE_HEADER_MAGIC.len()] != KEYSTORE_HEADER_MAGIC {
            return Err(Error::InvalidMagic);
        }
        if bytes[7] != KEYSTORE_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(bytes[7]));
        }
        if bytes.len() != KEYSTORE_HEADER_LEN {
            return Err(Error::InvalidHeaderLen {
                expected: KEYSTORE_HEADER_LEN,
                actual: bytes.len(),
            });
        }

        let mut revision_bytes = [0u8; 8];
        revision_bytes.copy_from_slice(&bytes[9..17]);
        let revision = u64::from_be_bytes(revision_bytes);

        Ok(Self {
            slot_count: bytes[8],
            revision,
        })
    }

    /// Keystore format version byte.
    pub fn version(&self) -> u8 {
        KEYSTORE_FORMAT_VERSION
    }

    /// Number of slots declared by the header.
    pub fn slot_count(&self) -> u8 {
        self.slot_count
    }

    /// Monotonic keystore revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Encoded keystore header length: 17 bytes.
    pub fn header_len(&self) -> usize {
        KEYSTORE_HEADER_LEN
    }

    /// Encode the keystore header with big-endian integers.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(KEYSTORE_HEADER_LEN);
        bytes.extend_from_slice(&KEYSTORE_HEADER_MAGIC);
        bytes.push(KEYSTORE_FORMAT_VERSION);
        bytes.push(self.slot_count);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes
    }
}

/// Parsed v1 keystore: a header followed by its fixed-width key slots.
pub struct Keystore {
    header: KeystoreHeader,
    slots: Vec<RegistrySlot>,
}

impl Keystore {
    /// Build a keystore from a validated header and registered slot codecs.
    ///
    /// The header `slot_count` must match the number of slots, and an empty
    /// keystore returns [`Error::NoSlot`].
    pub fn new(header: KeystoreHeader, slots: Vec<RegistrySlot>) -> Result<Self> {
        let expected = usize::from(header.slot_count());
        let actual = slots.len();
        if expected != actual {
            return Err(Error::InvalidSlotCount { expected, actual });
        }
        if slots.is_empty() {
            return Err(Error::NoSlot);
        }
        validate_slot_headers(&header, &slots)?;
        Ok(Self { header, slots })
    }

    /// Parse and validate a complete keystore from its canonical encoding.
    ///
    /// A keystore declaring zero slots returns [`Error::NoSlot`]. A missing or
    /// trailing slot section returns [`Error::InvalidSlotLen`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < KEYSTORE_HEADER_LEN {
            return Err(Error::InvalidHeaderLen {
                expected: KEYSTORE_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let header = KeystoreHeader::from_bytes(&bytes[..KEYSTORE_HEADER_LEN])?;

        let slot_count = usize::from(header.slot_count());
        let slots_bytes = &bytes[KEYSTORE_HEADER_LEN..];
        let mut remaining = slots_bytes;
        let mut slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            let header = SlotHeader::from_bytes(remaining)?;
            let body_len = slot_body_len(header.slot_type())?;
            let total_len = SLOT_HEADER_LEN + body_len;
            if remaining.len() < total_len {
                return Err(Error::InvalidSlotLen {
                    expected: total_len,
                    actual: remaining.len(),
                });
            }
            let slot = RegistrySlot::from_parts(header, &remaining[SLOT_HEADER_LEN..total_len])?;
            slots.push(slot);
            remaining = &remaining[total_len..];
        }
        if !remaining.is_empty() {
            return Err(Error::InvalidSlotLen {
                expected: slots_bytes.len() - remaining.len(),
                actual: slots_bytes.len(),
            });
        }
        if slot_count == 0 {
            return Err(Error::NoSlot);
        }
        validate_slot_headers(&header, &slots)?;

        Ok(Self { header, slots })
    }

    /// Borrow the parsed keystore header.
    pub fn header(&self) -> &KeystoreHeader {
        &self.header
    }

    /// Borrow the parsed key slots in keystore order.
    pub fn slots(&self) -> &[RegistrySlot] {
        &self.slots
    }

    /// Encode the header and all slots in canonical order.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.header.to_bytes();
        for slot in &self.slots {
            bytes.extend_from_slice(&slot.to_bytes());
        }
        bytes
    }
}

/// Check that every slot header mirrors the keystore header and its position.
fn validate_slot_headers(header: &KeystoreHeader, slots: &[RegistrySlot]) -> Result<()> {
    for (index, slot) in slots.iter().enumerate() {
        let slot_header = slot.header();
        if slot_header.revision() != header.revision()
            || slot_header.slot_count() != header.slot_count()
            || slot_header.slot_index() != index as u8
        {
            return Err(Error::SlotHeaderMismatch);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{KEYSTORE_HEADER_LEN, Keystore, KeystoreHeader};
    use crate::error::Error;
    use crate::secret::{SecretBuf, SecretBytes};
    use crate::slot::{
        ARGON2_SLOT_TYPE, Argon2Params, Argon2Slot, Argon2SlotAad, RegistrySlot, SlotHeader,
    };

    fn test_password() -> SecretBuf {
        let mut buf = SecretBuf::with_capacity(28);
        buf.append(b"correct horse battery staple")
            .expect("test secret fits");
        buf
    }

    fn slot_for(index: u8, count: u8, revision: u64) -> RegistrySlot {
        let aad = Argon2SlotAad {
            header: SlotHeader::new(revision, ARGON2_SLOT_TYPE, index, count),
            nonce: [0x50 + index; 24],
            salt: [0x40 + index; 16],
            params: Argon2Params {
                m_cost: 64,
                t_cost: 2,
                p_cost: 2,
            },
        };
        let slot = Argon2Slot::new(
            test_password(),
            SecretBytes::<32>::new([0x22 + index; 32]),
            aad,
        )
        .expect("create slot");
        RegistrySlot::Argon2(slot)
    }

    #[test]
    fn keystore_with_matching_slot_headers_round_trips() {
        let header = KeystoreHeader::new(2, 0x0102_0304_0506_0708);
        let slots = vec![
            slot_for(0, 2, header.revision()),
            slot_for(1, 2, header.revision()),
        ];
        let keystore = Keystore::new(header, slots).expect("build keystore");

        let bytes = keystore.to_bytes();
        assert_eq!(bytes.len(), KEYSTORE_HEADER_LEN + 2 * 114);
        let parsed = Keystore::from_bytes(&bytes).expect("parse keystore");
        assert_eq!(parsed.header(), &header);
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn keystore_new_rejects_slot_header_disagreement_and_reordering() {
        let header = KeystoreHeader::new(2, 7);
        for bad in [
            vec![slot_for(0, 2, 7), slot_for(1, 2, 8)],
            vec![slot_for(0, 2, 7), slot_for(1, 3, 7)],
            vec![slot_for(0, 2, 7), slot_for(2, 2, 7)],
            vec![slot_for(1, 2, 7), slot_for(0, 2, 7)],
        ] {
            assert!(matches!(
                Keystore::new(header, bad),
                Err(Error::SlotHeaderMismatch)
            ));
        }
    }

    #[test]
    fn keystore_from_bytes_rejects_tampered_slot_header_fields() {
        let header = KeystoreHeader::new(1, 7);
        let keystore = Keystore::new(header, vec![slot_for(0, 1, 7)]).expect("build keystore");
        let bytes = keystore.to_bytes();

        for offset in [
            KEYSTORE_HEADER_LEN + 1,  // revision
            KEYSTORE_HEADER_LEN + 10, // slot_index
            KEYSTORE_HEADER_LEN + 11, // slot_count
        ] {
            let mut tampered = bytes.clone();
            tampered[offset] ^= 0x01;
            assert!(
                matches!(
                    Keystore::from_bytes(&tampered),
                    Err(Error::SlotHeaderMismatch)
                ),
                "tampered slot header offset {offset} must be rejected"
            );
        }

        let mut bad_version = bytes.clone();
        bad_version[KEYSTORE_HEADER_LEN] = 0x02;
        assert!(matches!(
            Keystore::from_bytes(&bad_version),
            Err(Error::UnsupportedVersion(0x02))
        ));
    }
}
