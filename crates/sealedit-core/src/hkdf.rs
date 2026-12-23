//! HKDF-SHA256 domain-separated key derivation for slot wrapping and key-tree
//! nodes.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::secret::SecretBytes;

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

/// Derive the 32-byte node key for one key-tree step.
///
/// `node_key = HKDF(parent_key, salt = seed,
/// info = "sealedit-node-key-v1")`.
pub fn derive_node_key(parent_key: &SecretBytes<32>, seed: &SecretBytes<16>) -> SecretBytes<32> {
    let mut node_key = SecretBytes::<32>::zeroed();
    derive(
        parent_key.as_bytes(),
        seed.as_bytes(),
        NODE_KEY_INFO,
        node_key.as_mut_bytes(),
    );
    node_key
}

fn derive(ikm: &[u8; 32], salt: &[u8], info: &[u8], out: &mut [u8; 32]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("32-byte output fits the HKDF-SHA256 length limit");
}

#[cfg(test)]
mod tests {
    use super::{derive_node_key, derive_wrap_key};
    use crate::secret::SecretBytes;

    // Expected values computed independently with OpenSSL `kdf HKDF`
    // (HKDF-SHA256, 32-byte output) from the frozen FORMAT.md section 4 formula.
    const WRAP_KEY_VECTOR: [u8; 32] = [
        0x45, 0xd9, 0xac, 0x4a, 0x55, 0xe1, 0x5f, 0x7e, 0x73, 0x91, 0x33, 0x02, 0x9f, 0x4b, 0x41,
        0xfc, 0xf9, 0x04, 0x8a, 0x62, 0xda, 0xd7, 0x3e, 0x21, 0x49, 0x4e, 0xc0, 0x15, 0x9e, 0x25,
        0x08, 0x8f,
    ];

    const NODE_KEY_VECTOR: [u8; 32] = [
        0x7e, 0x56, 0x3a, 0xe2, 0x97, 0xb3, 0xa7, 0x08, 0x1d, 0xd2, 0x29, 0xf1, 0xde, 0x12, 0x65,
        0x80, 0xda, 0xee, 0xb4, 0xf3, 0x30, 0xda, 0x2a, 0xc1, 0x98, 0x8c, 0x87, 0x6f, 0xa1, 0xba,
        0x56, 0xf5,
    ];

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
    fn node_key_matches_frozen_vector_and_is_node_key() {
        let parent = SecretBytes::<32>::new([0x33u8; 32]);
        let seed = SecretBytes::<16>::new([0x44u8; 16]);

        let node_key: SecretBytes<32> = derive_node_key(&parent, &seed);

        assert_eq!(node_key.as_bytes(), &NODE_KEY_VECTOR);
        assert_eq!(node_key.as_bytes().len(), 32);
    }

    #[test]
    fn node_key_binds_seed() {
        let parent = SecretBytes::<32>::new([0x33u8; 32]);

        let seed_a = derive_node_key(&parent, &SecretBytes::<16>::new([0x44u8; 16]));
        let seed_b = derive_node_key(&parent, &SecretBytes::<16>::new([0x45u8; 16]));

        assert_ne!(seed_a.as_bytes(), seed_b.as_bytes());
    }

    #[test]
    fn node_key_binds_parent_key() {
        let seed = SecretBytes::<16>::new([0x44u8; 16]);

        let from_a = derive_node_key(&SecretBytes::<32>::new([0x33u8; 32]), &seed);
        let from_b = derive_node_key(&SecretBytes::<32>::new([0x34u8; 32]), &seed);

        assert_ne!(from_a.as_bytes(), from_b.as_bytes());
    }
}
