use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 16-byte seed derived from a parent node key.
///
/// `PartialEq` is derived for path equality checks only; it is not a
/// constant-time comparison and must not be used for secret verification.
/// `Debug` is redacted so assertion macros can use it without printing
/// secret bytes.
#[derive(PartialEq, Eq)]
pub struct NodeSeed([u8; 16]);

impl NodeSeed {
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Drop for NodeSeed {
    fn drop(&mut self) {
        wipe_seed(&mut self.0);
    }
}

impl ZeroizeOnDrop for NodeSeed {}

impl fmt::Debug for NodeSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeSeed([REDACTED])")
    }
}

/// Erase a 16-byte seed via `zeroize`.
fn wipe_seed(seed: &mut [u8; 16]) {
    seed.zeroize();
}
