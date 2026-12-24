//! Fixed-size slot header decoded before any slot body or AAD selection.
//!
//! Layout (FORMAT.md section 3.2):
//! `version(1) || revision(8, BE) || slot_type(1) || slot_index(1) || slot_count(1)`.
//!
//! The 12 encoded bytes are used verbatim as the prefix of `slot_aad`, so any
//! change to a header field invalidates that slot's authentication tag.

use crate::error::{Error, Result};

/// Length of the fixed v1 slot header in bytes.
pub const SLOT_HEADER_LEN: usize = 12;

/// The only supported v1 slot header version byte.
pub const SLOT_FORMAT_VERSION: u8 = 0x01;

/// Fixed header shared by every v1 key slot, decoded before body dispatch.
///
/// `slot_type` selects the slot scheme, which determines the body layout and
/// the `slot_aad` composition. `revision`, `slot_index` and `slot_count` mirror
/// the keystore header and the slot's position within it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotHeader {
    version: u8,
    revision: u64,
    slot_type: u8,
    slot_index: u8,
    slot_count: u8,
}

impl SlotHeader {
    /// Build a v1 slot header with the current format version.
    pub fn new(revision: u64, slot_type: u8, slot_index: u8, slot_count: u8) -> Self {
        Self {
            version: SLOT_FORMAT_VERSION,
            revision,
            slot_type,
            slot_index,
            slot_count,
        }
    }

    /// Decode the fixed 12-byte header from the start of `bytes`.
    ///
    /// Trailing body bytes are ignored so the header can always be decoded
    /// first. Unknown versions return [`Error::UnsupportedVersion`] and input
    /// shorter than [`SLOT_HEADER_LEN`] returns [`Error::InvalidSlotLen`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SLOT_HEADER_LEN {
            return Err(Error::InvalidSlotLen {
                expected: SLOT_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != SLOT_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(bytes[0]));
        }

        let mut revision_bytes = [0u8; 8];
        revision_bytes.copy_from_slice(&bytes[1..9]);

        Ok(Self {
            version: bytes[0],
            revision: u64::from_be_bytes(revision_bytes),
            slot_type: bytes[9],
            slot_index: bytes[10],
            slot_count: bytes[11],
        })
    }

    /// Encode the header as its canonical 12-byte sequence.
    pub fn to_bytes(&self) -> [u8; SLOT_HEADER_LEN] {
        let mut bytes = [0u8; SLOT_HEADER_LEN];
        bytes[0] = self.version;
        bytes[1..9].copy_from_slice(&self.revision.to_be_bytes());
        bytes[9] = self.slot_type;
        bytes[10] = self.slot_index;
        bytes[11] = self.slot_count;
        bytes
    }

    /// Slot header version byte.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Monotonic keystore revision mirrored into this slot.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Slot scheme id determining the body layout and `slot_aad` composition.
    pub fn slot_type(&self) -> u8 {
        self.slot_type
    }

    /// Zero-based position of this slot in the keystore.
    pub fn slot_index(&self) -> u8 {
        self.slot_index
    }

    /// Total number of slots in the keystore.
    pub fn slot_count(&self) -> u8 {
        self.slot_count
    }
}

#[cfg(test)]
mod tests {
    use super::SlotHeader;
    use crate::error::Error;

    #[test]
    fn header_round_trip_is_12_bytes_with_be_revision() {
        let header = SlotHeader::new(0x0102_0304_0506_0708, 0x01, 2, 3);
        let bytes = header.to_bytes();

        let mut expected = [0u8; 12];
        expected[0] = 0x01;
        expected[1..9].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        expected[9] = 0x01;
        expected[10] = 2;
        expected[11] = 3;
        assert_eq!(bytes, expected);

        let parsed = SlotHeader::from_bytes(&bytes).expect("parse frozen header");
        assert_eq!(parsed, header);
        assert_eq!(parsed.version(), 0x01);
        assert_eq!(parsed.revision(), 0x0102_0304_0506_0708);
        assert_eq!(parsed.slot_type(), 0x01);
        assert_eq!(parsed.slot_index(), 2);
        assert_eq!(parsed.slot_count(), 3);
    }

    #[test]
    fn header_rejects_unsupported_version() {
        let mut bytes = SlotHeader::new(1, 0x01, 0, 1).to_bytes();
        for version in [0x00, 0x02, 0xff] {
            bytes[0] = version;
            let err = SlotHeader::from_bytes(&bytes).expect_err("version must be rejected");
            assert!(
                matches!(err, Error::UnsupportedVersion(rejected) if rejected == version),
                "unexpected error for version {version:#04x}: {err:?}"
            );
        }
    }

    #[test]
    fn header_rejects_short_input() {
        for len in [0usize, 1, 8, 9, 11] {
            let bytes = vec![0u8; len];
            let err = SlotHeader::from_bytes(&bytes).expect_err("short header must be rejected");
            assert!(
                matches!(err, Error::InvalidSlotLen { expected: 12, actual } if actual == len),
                "unexpected error for len={len}: {err:?}"
            );
        }
    }

    #[test]
    fn header_ignores_trailing_body_bytes() {
        let header = SlotHeader::new(7, 0x01, 0, 1);
        let mut bytes = header.to_bytes().to_vec();
        bytes.extend_from_slice(&[0xaa; 102]);
        assert_eq!(
            SlotHeader::from_bytes(&bytes).expect("parse prefix"),
            header
        );
    }
}
