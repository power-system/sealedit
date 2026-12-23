//! Generic root-key wrapping entry point.

use crate::error::{Error, Result};
use crate::secret::SecretBytes;
use crate::slot::Slot;

/// Wrap `root_key` through `slot` and validate the encoded length.
pub fn wrap_root_key<S: Slot + ?Sized>(slot: &S, root_key: &SecretBytes<32>) -> Result<Vec<u8>> {
    let wrapped = slot.wrap_root_key(root_key)?;
    if wrapped.len() != slot.wrapped_len() {
        return Err(Error::AuthFailed);
    }
    Ok(wrapped)
}
