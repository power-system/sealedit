use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("authentication failed: keystore or ciphertext failed integrity check")]
    AuthFailed,

    #[error("invalid wrapped root key length: {0}")]
    InvalidWrappedLen(usize),

    #[error("invalid slot length: expected {expected} bytes, got {actual}")]
    InvalidSlotLen { expected: usize, actual: usize },

    #[error("invalid slot count: expected {expected}, got {actual}")]
    InvalidSlotCount { expected: usize, actual: usize },

    #[error("invalid header magic")]
    InvalidMagic,

    #[error("invalid header length: expected {expected} bytes, got {actual}")]
    InvalidHeaderLen { expected: usize, actual: usize },

    #[error("invalid nonce length: expected {expected} bytes, got {actual}")]
    InvalidNonceLen { expected: usize, actual: usize },

    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported AEAD algorithm id: {0}")]
    UnsupportedAead(u8),

    #[error("unsupported slot type id: {0}")]
    UnsupportedSlotType(u8),

    #[error("slot header disagrees with keystore header or slot index")]
    SlotHeaderMismatch,

    #[error("node path is missing")]
    NodePathMissing,

    #[error("invalid node path")]
    InvalidNodePath,

    #[error("unsupported Argon2 parameters: {0}")]
    UnsupportedArgon2Params(argon2::Error),

    #[error("Argon2 key derivation failed: {0}")]
    KdfFailed(argon2::Error),

    #[error("no usable key slot")]
    NoSlot,

    #[error("file is locked by another process")]
    FileLocked,

    #[error("failed to lock memory")]
    MlockFailed,

    #[error("plaintext exceeds maximum size: limit {limit} bytes, got {actual} bytes")]
    PlaintextTooLarge { limit: u64, actual: u64 },

    #[error("plaintext carrier is already sealed")]
    CarrierSealed,

    #[error("plaintext carrier has not been sealed")]
    CarrierNotSealed,

    #[error("plaintext carrier readback failed integrity check")]
    CarrierReadbackMismatch,

    #[error("editor timed out")]
    EditorTimeout,

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn slot_header_errors_display_readably() {
        assert_eq!(
            Error::UnsupportedSlotType(0x03).to_string(),
            "unsupported slot type id: 3"
        );
        assert_eq!(
            Error::SlotHeaderMismatch.to_string(),
            "slot header disagrees with keystore header or slot index"
        );
    }
}
