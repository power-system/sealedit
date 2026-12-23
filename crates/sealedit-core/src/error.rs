use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("authentication failed: keystore or ciphertext failed integrity check")]
    AuthFailed,

    #[error("invalid wrapped root key length: {0}")]
    InvalidWrappedLen(usize),

    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported AEAD algorithm id: {0}")]
    UnsupportedAead(u8),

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

    #[error("editor timed out")]
    EditorTimeout,

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
