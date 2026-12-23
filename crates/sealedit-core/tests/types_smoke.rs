use sealedit_core::secret::SecretBytes;
use sealedit_core::slot::argon2::Argon2Params;
use sealedit_core::types::{MAX_NODE_DEPTH, MAX_PLAINTEXT_BYTES};

#[test]
fn node_seed_is_secret_bytes_16() {
    let seed = SecretBytes::<16>::new([1u8; 16]);
    assert_eq!(seed.as_bytes(), &[1u8; 16]);
}

#[test]
fn root_and_node_keys_use_secret_bytes_32() {
    let root: SecretBytes<32> = SecretBytes::new([7u8; 32]);
    let node: SecretBytes<32> = root;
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
