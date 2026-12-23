use sealedit_core::secret::key::{NodeKey, RootKey};
use sealedit_core::secret::seed::NodeSeed;
use sealedit_core::slot::argon2::Argon2Params;
use sealedit_core::types::{MAX_NODE_DEPTH, MAX_PLAINTEXT_BYTES};

#[test]
fn node_seed_partial_eq_is_usable() {
    assert_eq!(NodeSeed::new([1u8; 16]), NodeSeed::new([1u8; 16]));
    assert_ne!(NodeSeed::new([1u8; 16]), NodeSeed::new([2u8; 16]));
}

#[test]
fn root_key_is_node_key() {
    // A type alias, not a second struct: no conversion, no extra wrapper.
    let root = RootKey::new([7u8; 32]);
    let node: NodeKey = root;
    assert_eq!(node.as_bytes(), &[7u8; 32]);
}

#[test]
fn limits_and_default_params_are_stable() {
    assert_eq!(MAX_NODE_DEPTH, 32);
    assert_eq!(MAX_PLAINTEXT_BYTES, 268_435_456);
    assert_eq!(
        Argon2Params::default(),
        Argon2Params {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    );
}
