//! HKDF-SHA256 domain-separated key derivation for slot wrapping and seed-tree
//! walks.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::secret::SecretBytes;
use crate::seed::{Seed, SeedTree, resolve_path};
use crate::types::MAX_NODE_DEPTH;

const WRAP_KEY_INFO: &[u8] = b"sealedit-wrap-key-v1";
const NODE_KEY_INFO: &[u8] = b"sealedit-node-key-v1";

/// Derive the 32-byte slot wrapping key from the password key.
///
/// `wrap_key = HKDF(PK, salt = slot.salt || slot_type,
/// info = "sealedit-wrap-key-v1")`, bound to a single slot.
pub fn derive_wrap_key(
    pk: &SecretBytes<32>,
    slot_salt: &[u8; 16],
    slot_type: u8,
) -> SecretBytes<32> {
    let mut salt = [0u8; 17];
    salt[..16].copy_from_slice(slot_salt);
    salt[16] = slot_type;

    let mut wrap_key = SecretBytes::<32>::zeroed();
    derive(pk.as_bytes(), &salt, WRAP_KEY_INFO, wrap_key.as_mut_bytes());
    wrap_key
}

/// Derive the 32-byte key for one seed-tree step.
///
/// `key = HKDF(parent_key, salt = seed, info = "sealedit-node-key-v1")`.
pub fn derive_node_key(parent_key: &SecretBytes<32>, seed: &Seed) -> SecretBytes<32> {
    let mut key = SecretBytes::<32>::zeroed();
    derive(
        parent_key.as_bytes(),
        seed,
        NODE_KEY_INFO,
        key.as_mut_bytes(),
    );
    key
}

/// Walk an explicit root-to-leaf `path` of seeds from `root_key`.
///
/// Empty paths and paths longer than [`MAX_NODE_DEPTH`] return
/// [`Error::InvalidNodePath`]. Intermediate keys are erased when replaced
/// and when the returned key is dropped; `root_key` is only borrowed.
pub fn walk_path(root_key: &SecretBytes<32>, path: &[Seed]) -> Result<SecretBytes<32>> {
    if path.is_empty() || path.len() > MAX_NODE_DEPTH {
        return Err(Error::InvalidNodePath);
    }

    let mut key = derive_node_key(root_key, &path[0]);
    for seed in &path[1..] {
        key = derive_node_key(&key, seed);
    }
    Ok(key)
}

/// Derive the cacheable 32-byte key at `parent_seed`.
///
/// The root-to-node path is resolved from `tree` by following recorded
/// parent-child links up to the implicit root key. `root_key` is borrowed only
/// for this derivation and is never stored; the returned key belongs to
/// `parent_seed` and may be cached by an epoch-aware cache.
///
/// [`Error::NodePathMissing`] is returned when `parent_seed` or one of its
/// ancestors is absent from `tree`; [`Error::InvalidNodePath`] is returned for
/// a cycle or a path longer than [`MAX_NODE_DEPTH`].
pub fn walk_tree(
    root_key: &SecretBytes<32>,
    tree: &impl SeedTree,
    parent_seed: &Seed,
) -> Result<SecretBytes<32>> {
    let path = resolve_path(tree, parent_seed)?;
    walk_path(root_key, &path)
}

fn derive(ikm: &[u8; 32], salt: &[u8], info: &[u8], out: &mut [u8; 32]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("32-byte output fits the HKDF-SHA256 length limit");
}

#[cfg(test)]
mod tests {
    use super::{derive_node_key, derive_wrap_key, walk_path, walk_tree};
    use crate::error::Error;
    use crate::secret::SecretBytes;
    use crate::seed::{ConfigSeedTree, Seed};
    use crate::types::MAX_NODE_DEPTH;

    // Expected values computed independently with OpenSSL `kdf HKDF`
    // (HKDF-SHA256, 32-byte output) from the frozen FORMAT.md section 4 formula.
    const WRAP_KEY_VECTOR: [u8; 32] = [
        0x45, 0xd9, 0xac, 0x4a, 0x55, 0xe1, 0x5f, 0x7e, 0x73, 0x91, 0x33, 0x02, 0x9f, 0x4b, 0x41,
        0xfc, 0xf9, 0x04, 0x8a, 0x62, 0xda, 0xd7, 0x3e, 0x21, 0x49, 0x4e, 0xc0, 0x15, 0x9e, 0x25,
        0x08, 0x8f,
    ];

    const KEY_VECTOR: [u8; 32] = [
        0x7e, 0x56, 0x3a, 0xe2, 0x97, 0xb3, 0xa7, 0x08, 0x1d, 0xd2, 0x29, 0xf1, 0xde, 0x12, 0x65,
        0x80, 0xda, 0xee, 0xb4, 0xf3, 0x30, 0xda, 0x2a, 0xc1, 0x98, 0x8c, 0x87, 0x6f, 0xa1, 0xba,
        0x56, 0xf5,
    ];

    fn seed(value: u8) -> Seed {
        [value; 16]
    }

    fn chain(length: usize) -> ConfigSeedTree {
        let mut tree = ConfigSeedTree::new();
        for i in 0..length {
            tree.insert(seed(i as u8), (i > 0).then(|| seed((i - 1) as u8)));
        }
        tree
    }

    fn manual_chain(root: &SecretBytes<32>, path: &[Seed]) -> SecretBytes<32> {
        let mut key = derive_node_key(root, &path[0]);
        for seed in &path[1..] {
            key = derive_node_key(&key, seed);
        }
        key
    }

    #[test]
    fn wrap_key_matches_frozen_vector_and_is_secret_bytes32() {
        let pk = SecretBytes::<32>::new([0x11u8; 32]);
        let salt = [0x22u8; 16];

        let wrap_key: SecretBytes<32> = derive_wrap_key(&pk, &salt, 0x01);

        assert_eq!(wrap_key.as_bytes(), &WRAP_KEY_VECTOR);
        assert_eq!(wrap_key.as_bytes().len(), 32);
    }

    #[test]
    fn same_pk_with_different_slot_salt_yields_different_wrap_key() {
        let pk = SecretBytes::<32>::new([0x11u8; 32]);
        let salt_a = [0x22u8; 16];
        let salt_b = [0x23u8; 16];

        let wrap_a = derive_wrap_key(&pk, &salt_a, 0x01);
        let wrap_b = derive_wrap_key(&pk, &salt_b, 0x01);

        assert_ne!(wrap_a.as_bytes(), wrap_b.as_bytes());
    }

    #[test]
    fn wrap_key_binds_slot_type() {
        let pk = SecretBytes::<32>::new([0x11u8; 32]);
        let salt = [0x22u8; 16];

        let slot_a = derive_wrap_key(&pk, &salt, 0x01);
        let slot_b = derive_wrap_key(&pk, &salt, 0x02);

        assert_ne!(slot_a.as_bytes(), slot_b.as_bytes());
    }

    #[test]
    fn wrap_key_is_deterministic() {
        let pk = SecretBytes::<32>::new([0x11u8; 32]);
        let salt = [0x22u8; 16];

        let first = derive_wrap_key(&pk, &salt, 0x01);
        let second = derive_wrap_key(&pk, &salt, 0x01);

        assert_eq!(first.as_bytes(), second.as_bytes());
    }

    #[test]
    fn key_matches_frozen_vector_and_is_key() {
        let parent = SecretBytes::<32>::new([0x33u8; 32]);
        let seed = [0x44u8; 16];

        let key: SecretBytes<32> = derive_node_key(&parent, &seed);

        assert_eq!(key.as_bytes(), &KEY_VECTOR);
        assert_eq!(key.as_bytes().len(), 32);
    }

    #[test]
    fn key_binds_seed() {
        let parent = SecretBytes::<32>::new([0x33u8; 32]);

        let seed_a = derive_node_key(&parent, &[0x44u8; 16]);
        let seed_b = derive_node_key(&parent, &[0x45u8; 16]);

        assert_ne!(seed_a.as_bytes(), seed_b.as_bytes());
    }

    #[test]
    fn key_binds_parent_key() {
        let seed = [0x44u8; 16];

        let from_a = derive_node_key(&SecretBytes::<32>::new([0x33u8; 32]), &seed);
        let from_b = derive_node_key(&SecretBytes::<32>::new([0x34u8; 32]), &seed);

        assert_ne!(from_a.as_bytes(), from_b.as_bytes());
    }

    #[test]
    fn config_parent_child_links_resolve_the_path_to_parent_seed() {
        let mut tree = ConfigSeedTree::new();
        tree.insert(seed(0x10), None);
        tree.insert(seed(0x20), Some(seed(0x10)));
        tree.insert(seed(0x30), Some(seed(0x20)));
        let root = SecretBytes::<32>::new([0x11; 32]);

        let parent_key: SecretBytes<32> =
            walk_tree(&root, &tree, &seed(0x30)).expect("resolve config path");

        assert_eq!(
            parent_key.as_bytes(),
            manual_chain(&root, &[seed(0x10), seed(0x20), seed(0x30)]).as_bytes()
        );
    }

    #[test]
    fn missing_seed_or_broken_ancestor_returns_node_path_missing() {
        let root = SecretBytes::<32>::new([0x11; 32]);
        let mut tree = ConfigSeedTree::new();
        tree.insert(seed(0x20), Some(seed(0x99)));

        assert!(matches!(
            walk_tree(&root, &tree, &seed(0xff)),
            Err(Error::NodePathMissing)
        ));
        assert!(matches!(
            walk_tree(&root, &tree, &seed(0x20)),
            Err(Error::NodePathMissing)
        ));
    }

    #[test]
    fn cycle_returns_invalid_node_path() {
        let root = SecretBytes::<32>::new([0x11; 32]);
        let mut tree = ConfigSeedTree::new();
        tree.insert(seed(0x10), Some(seed(0x20)));
        tree.insert(seed(0x20), Some(seed(0x10)));

        assert!(matches!(
            walk_tree(&root, &tree, &seed(0x10)),
            Err(Error::InvalidNodePath)
        ));
    }

    #[test]
    fn depth_32_boundary_holds_for_parent_and_walks() {
        let root = SecretBytes::<32>::new([0x11; 32]);
        let at_limit = chain(MAX_NODE_DEPTH);
        let over_limit = chain(MAX_NODE_DEPTH + 1);
        let path: Vec<Seed> = (0..MAX_NODE_DEPTH).map(|i| seed(i as u8)).collect();

        let parent_key = walk_tree(&root, &at_limit, path.last().expect("path"))
            .expect("depth 32 parent path must be accepted");
        assert_eq!(parent_key.as_bytes(), manual_chain(&root, &path).as_bytes());
        assert!(matches!(
            walk_tree(&root, &over_limit, &seed((MAX_NODE_DEPTH) as u8)),
            Err(Error::InvalidNodePath)
        ));

        let walk_key = walk_path(&root, &path).expect("depth 32 walk must be accepted");
        assert_eq!(walk_key.as_bytes(), manual_chain(&root, &path).as_bytes());
        let over_path: Vec<Seed> = (0..MAX_NODE_DEPTH + 1).map(|i| seed(i as u8)).collect();
        assert!(matches!(
            walk_path(&root, &over_path),
            Err(Error::InvalidNodePath)
        ));
    }

    #[test]
    fn root_key_is_never_reused_across_derivations() {
        let mut tree = ConfigSeedTree::new();
        tree.insert(seed(0x10), None);
        let first_root = SecretBytes::<32>::new([0x01; 32]);
        let second_root = SecretBytes::<32>::new([0x02; 32]);

        let first = walk_tree(&first_root, &tree, &seed(0x10)).expect("first");
        let second = walk_tree(&second_root, &tree, &seed(0x10)).expect("second");
        assert_ne!(first.as_bytes(), second.as_bytes());
    }

    #[test]
    fn walk_path_rejects_empty_and_overdeep_explicit_paths() {
        let root = SecretBytes::<32>::new([0x11; 32]);
        let empty: [Seed; 0] = [];
        let over_limit: Vec<Seed> = (0..MAX_NODE_DEPTH + 1).map(|i| seed(i as u8)).collect();

        assert!(matches!(
            walk_path(&root, &empty),
            Err(Error::InvalidNodePath)
        ));
        assert!(matches!(
            walk_path(&root, &over_limit),
            Err(Error::InvalidNodePath)
        ));
        assert_eq!(
            walk_path(&root, &[seed(0x10), seed(0x20)])
                .expect("walk path")
                .as_bytes(),
            manual_chain(&root, &[seed(0x10), seed(0x20)]).as_bytes()
        );
    }
}
