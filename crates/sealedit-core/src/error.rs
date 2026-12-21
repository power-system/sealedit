use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("authentication failed: keystore or ciphertext failed integrity check")]
    AuthFailed,

    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported AEAD algorithm id: {0}")]
    UnsupportedAead(u8),

    #[error("node path is missing")]
    NodePathMissing,

    #[error("invalid node path")]
    InvalidNodePath,

    #[error("no usable key slot")]
    NoSlot,

    #[error("file is locked by another process")]
    FileLocked,

    #[error("failed to lock memory")]
    MlockFailed,

    #[error("editor timed out")]
    EditorTimeout,

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
