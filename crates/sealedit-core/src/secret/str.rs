use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret string read from the prompt. Deliberately implements neither
/// `Clone`, `Display`, `Deref`, `AsRef`, `Serialize` nor `Deserialize`.
pub struct SecretStr(Box<str>);

impl SecretStr {
    /// Consume the `String`; `into_boxed_str` performs no byte copy.
    pub fn new(s: String) -> Self {
        Self(s.into_boxed_str())
    }

    /// Scope-based access: the `&str` cannot outlive the closure.
    pub fn with_password<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        f(&self.0)
    }
}

impl Zeroize for SecretStr {
    fn zeroize(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl Drop for SecretStr {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretStr {}

impl fmt::Debug for SecretStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretStr([REDACTED])")
    }
}
