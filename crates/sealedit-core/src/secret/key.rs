use crate::secret;

/// 32-byte key for a node in the key tree. The tree root is the node at an
/// empty path, so `RootKey` is a semantic alias of this type.
pub type NodeKey = secret::SecretBytes32;

/// The key at the tree root. Same type as `NodeKey`; kept as a name for
/// call sites that unwrap a keystore slot.
pub type RootKey = NodeKey;
