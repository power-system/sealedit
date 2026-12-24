//! Keystore header and slot container codec for the frozen v1 format.
//!
//! Keystore header layout (FORMAT.md section 3.1):
//! `magic(7) || version(1) || slot_count(1) || revision(8, BE)`.
//!
//! Each key slot is a fixed 104-byte v1 slot (FORMAT.md section 3.2).

use crate::error::{Error, Result};
use crate::slot::{RegistrySlot, Slot, slot_from_prefix};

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
            let (slot, consumed) = slot_from_prefix(remaining)?;
            slots.push(slot);
            remaining = &remaining[consumed..];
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
