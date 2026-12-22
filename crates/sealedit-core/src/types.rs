/// Maximum number of key-tree levels traversed during unlock.
pub const MAX_NODE_DEPTH: usize = 32;

/// Hard upper bound on plaintext size accepted by the whole-file path.
pub const MAX_PLAINTEXT_BYTES: u64 = 256 * 1024 * 1024;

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
