/// Maximum number of key-tree levels traversed during unlock.
pub const MAX_NODE_DEPTH: usize = 32;

/// Hard upper bound on plaintext size accepted by the whole-file path.
pub const MAX_PLAINTEXT_BYTES: u64 = 256 * 1024 * 1024;
