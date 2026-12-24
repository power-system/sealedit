//! Keystore slot abstraction.
//!
//! Every slot starts with the fixed 12-byte [`SlotHeader`], which is decoded
//! before any body or AAD selection. Each slot scheme lives in its own module
//! and implements [`Slot`]. Adding a new slot scheme means adding a new
//! implementation file and registering it in [`registry`].

pub mod argon2;

mod header;
mod registry;
mod slot_trait;

pub use argon2::{
    ARGON2_KEY_LEN, ARGON2_SLOT_AAD_LEN, ARGON2_SLOT_BODY_LEN, ARGON2_SLOT_LEN, ARGON2_SLOT_TYPE,
    ARGON2_WRAPPED_LEN, Argon2Params, Argon2Slot, Argon2SlotAad,
};
pub use header::{SLOT_FORMAT_VERSION, SLOT_HEADER_LEN, SlotHeader};
pub use registry::{RegistrySlot, slot_body_len};
pub use slot_trait::Slot;
