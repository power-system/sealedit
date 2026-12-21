use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum number of key-tree levels traversed during unlock.
pub const MAX_NODE_DEPTH: usize = 32;

/// Hard upper bound on plaintext size accepted by the whole-file path.
pub const MAX_PLAINTEXT_BYTES: u64 = 256 * 1024 * 1024;

/// 16-byte seed derived from a parent node key.
///
/// `PartialEq` is derived for path equality checks only; it is not a
/// constant-time comparison and must not be used for secret verification.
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

impl Zeroize for NodeSeed {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for NodeSeed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for NodeSeed {}

impl fmt::Debug for NodeSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeSeed([REDACTED])")
    }
}

/// 32-byte key for a node in the key tree.
pub struct NodeKey([u8; 32]);

impl NodeKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Zeroize for NodeKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for NodeKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for NodeKey {}

/// The key at the tree root. Same type as `NodeKey`; kept as a name for
/// call sites that unwrap a keystore slot.
pub type RootKey = NodeKey;

/// KDF cost parameters stored in a keystore slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Number of passes.
    pub t_cost: u32,
    /// Parallelism lanes.
    pub p_cost: u32,
}

impl Default for Argon2Params {
    /// Default profile: 64 MiB, 3 passes, 4 lanes.
    fn default() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}
