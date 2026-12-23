//! Password-based key derivation using Argon2id.

use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::{Error, Result};
use crate::secret::{SecretBuf, SecretBytes};
use crate::slot::argon2::Argon2Params;

/// Derive the 32-byte password key (`PK`) with Argon2id v19.
pub fn derive_password_key(
    password: &SecretBuf,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<SecretBytes<32>> {
    let argon2_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
        .map_err(Error::UnsupportedArgon2Params)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);

    let mut pk = SecretBytes::<32>::zeroed();
    argon2
        .hash_password_into(password.as_slice(), salt, pk.as_mut_bytes())
        .map_err(Error::KdfFailed)?;

    Ok(pk)
}

#[cfg(test)]
mod tests {
    use super::derive_password_key;
    use crate::error::Error;
    use crate::secret::{SecretBuf, SecretBytes};
    use crate::slot::argon2::Argon2Params;

    fn secret_buf(bytes: &[u8]) -> SecretBuf {
        let mut buf = SecretBuf::with_capacity(bytes.len());
        buf.append(bytes).expect("test secret fits");
        buf
    }

    #[test]
    fn derives_pk_with_default_params() {
        let password = secret_buf(b"correct horse battery staple");
        let salt = [0x11u8; 16];

        let pk: SecretBytes<32> =
            derive_password_key(&password, &salt, Argon2Params::default()).expect("derive PK");

        assert_ne!(pk.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn derivation_is_deterministic_and_salt_bound() {
        let password = secret_buf(b"correct horse battery staple");
        let params = Argon2Params {
            m_cost: 64,
            t_cost: 1,
            p_cost: 1,
        };

        let first = derive_password_key(&password, &[0x11u8; 16], params).expect("derive PK");
        let same = derive_password_key(&password, &[0x11u8; 16], params).expect("derive PK");
        let other_salt = derive_password_key(&password, &[0x22u8; 16], params).expect("derive PK");

        assert_eq!(first.as_bytes(), same.as_bytes());
        assert_ne!(first.as_bytes(), other_salt.as_bytes());
    }

    #[test]
    fn rejects_unsupported_params() {
        let password = secret_buf(b"correct horse battery staple");
        let salt = [0x11u8; 16];
        let invalid = [
            Argon2Params {
                m_cost: 0,
                t_cost: 3,
                p_cost: 1,
            },
            Argon2Params {
                m_cost: 65_536,
                t_cost: 0,
                p_cost: 1,
            },
            Argon2Params {
                m_cost: 65_536,
                t_cost: 3,
                p_cost: 0,
            },
            Argon2Params {
                m_cost: 31,
                t_cost: 3,
                p_cost: 4,
            },
        ];

        for params in invalid {
            let err = match derive_password_key(&password, &salt, params) {
                Ok(_) => panic!("expected unsupported params to be rejected: {params:?}"),
                Err(err) => err,
            };
            assert!(
                matches!(err, Error::UnsupportedArgon2Params(_)),
                "unexpected error for {params:?}: {err:?}"
            );
        }
    }
}
