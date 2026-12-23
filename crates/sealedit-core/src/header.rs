//! Encrypted file header codec for the frozen v1 format.
//!
//! Layout (FORMAT.md section 2.1):
//! `magic(7) || version(1) || aead_id(1) || generation(8, BE)
//!  || parent_node_seed(16) || leaf_node_seed(16) || content_nonce(nonce_len)`.
//!
//! The header length is `49 + nonce_len(aead_id)`; `content_nonce` is the only
//! variable-width field. The encoded header is also the content AAD
//! (FORMAT.md section 2.2).

use crate::content::nonce_len;
use crate::error::{Error, Result};

/// Fixed header prefix before the algorithm-dependent `content_nonce`:
/// `magic(7) || version(1) || aead_id(1) || generation(8)
/// || parent_node_seed(16) || leaf_node_seed(16)`.
pub const HEADER_PREFIX_LEN: usize = 49;

/// Magic bytes for the v1 encrypted file header: ASCII `SEDIT1` plus NUL.
pub const FILE_HEADER_MAGIC: [u8; 7] = *b"SEDIT1\0";

/// The only supported v1 file format version byte.
pub const FILE_FORMAT_VERSION: u8 = 0x01;

/// Length of a node seed in the file header.
pub const NODE_SEED_LEN: usize = 16;

/// Parsed and validated v1 encrypted file header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHeader {
    aead_id: u8,
    generation: u64,
    parent_node_seed: [u8; NODE_SEED_LEN],
    leaf_node_seed: [u8; NODE_SEED_LEN],
    content_nonce: Vec<u8>,
}

impl FileHeader {
    /// Build a v1 header, validating `aead_id` and the nonce width for that
    /// content AEAD.
    pub fn new(
        aead_id: u8,
        generation: u64,
        parent_node_seed: [u8; NODE_SEED_LEN],
        leaf_node_seed: [u8; NODE_SEED_LEN],
        content_nonce: Vec<u8>,
    ) -> Result<Self> {
        let nonce_len = nonce_len(aead_id)?;
        if content_nonce.len() != nonce_len {
            return Err(Error::InvalidNonceLen {
                expected: nonce_len,
                actual: content_nonce.len(),
            });
        }
        Ok(Self {
            aead_id,
            generation,
            parent_node_seed,
            leaf_node_seed,
            content_nonce,
        })
    }

    /// Parse and validate a complete header from its canonical encoding.
    ///
    /// Unknown versions return [`Error::UnsupportedVersion`], unknown or
    /// slot-only `aead_id` values return [`Error::UnsupportedAead`], and a
    /// truncated or overlong encoding returns [`Error::InvalidHeaderLen`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(Error::InvalidHeaderLen {
                expected: HEADER_PREFIX_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[..FILE_HEADER_MAGIC.len()] != FILE_HEADER_MAGIC {
            return Err(Error::InvalidMagic);
        }
        if bytes[7] != FILE_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(bytes[7]));
        }
        if bytes.len() < 9 {
            return Err(Error::InvalidHeaderLen {
                expected: HEADER_PREFIX_LEN,
                actual: bytes.len(),
            });
        }

        let expected = HEADER_PREFIX_LEN + nonce_len(bytes[8])?;
        if bytes.len() != expected {
            return Err(Error::InvalidHeaderLen {
                expected,
                actual: bytes.len(),
            });
        }

        let mut generation_bytes = [0u8; 8];
        generation_bytes.copy_from_slice(&bytes[9..17]);
        let generation = u64::from_be_bytes(generation_bytes);

        let mut parent_node_seed = [0u8; NODE_SEED_LEN];
        parent_node_seed.copy_from_slice(&bytes[17..33]);

        let mut leaf_node_seed = [0u8; NODE_SEED_LEN];
        leaf_node_seed.copy_from_slice(&bytes[33..49]);

        let content_nonce = bytes[HEADER_PREFIX_LEN..expected].to_vec();

        Ok(Self {
            aead_id: bytes[8],
            generation,
            parent_node_seed,
            leaf_node_seed,
            content_nonce,
        })
    }

    /// File format version byte.
    pub fn version(&self) -> u8 {
        FILE_FORMAT_VERSION
    }

    /// Content `aead_id` byte.
    pub fn aead_id(&self) -> u8 {
        self.aead_id
    }

    /// Monotonic file generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 16-byte parent node seed.
    pub fn parent_node_seed(&self) -> &[u8; NODE_SEED_LEN] {
        &self.parent_node_seed
    }

    /// 16-byte leaf node seed.
    pub fn leaf_node_seed(&self) -> &[u8; NODE_SEED_LEN] {
        &self.leaf_node_seed
    }

    /// Content nonce whose width is `nonce_len(aead_id)`.
    pub fn content_nonce(&self) -> &[u8] {
        &self.content_nonce
    }

    /// Encoded header length: `49 + nonce_len(aead_id)`.
    pub fn header_len(&self) -> usize {
        HEADER_PREFIX_LEN + self.content_nonce.len()
    }

    /// Encode the header with big-endian integers.
    ///
    /// The returned bytes are both the file header and the content AAD.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.header_len());
        bytes.extend_from_slice(&FILE_HEADER_MAGIC);
        bytes.push(FILE_FORMAT_VERSION);
        bytes.push(self.aead_id);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.parent_node_seed);
        bytes.extend_from_slice(&self.leaf_node_seed);
        bytes.extend_from_slice(&self.content_nonce);
        bytes
    }
}
