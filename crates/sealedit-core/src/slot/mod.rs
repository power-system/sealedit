//! Keystore slot abstraction.
//!
//! Each slot scheme lives in its own module and implements [`Slot`]. Adding a
//! new slot scheme means adding a new implementation file.

pub mod argon2;

mod slot_trait;

pub use argon2::{
    ARGON2_KEY_LEN, ARGON2_SLOT_AAD_LEN, ARGON2_SLOT_LEN, ARGON2_WRAPPED_LEN, Argon2Params,
    Argon2Slot, Argon2SlotAad, SLOT_ALGO_XCHACHA20_POLY1305_ID,
};
pub use slot_trait::Slot;
