//! Platform-independent plaintext carrier contract.
//!
//! A carrier holds decrypted plaintext for the duration of an external editor
//! session without retaining an extra userspace copy. Implementations live in
//! `sealedit-carrier`; `sealedit-core` defines only the trait and the shared
//! size bound ([`crate::types::MAX_PLAINTEXT_BYTES`]).

use crate::error::Result;
use crate::secret::SecretBuf;

/// Bounded, single-copy plaintext storage handed to an external editor.
///
/// Implementations must write plaintext directly to their backing storage and
/// must not cache plaintext in a separate heap buffer. Failures are returned to
/// the caller rather than silently ignored.
pub trait Carrier: Send {
    /// Write plaintext directly into the carrier.
    ///
    /// Cumulative bytes written must never exceed
    /// [`crate::types::MAX_PLAINTEXT_BYTES`]; an over-limit write is rejected
    /// with [`crate::error::Error::PlaintextTooLarge`] before any bytes are
    /// written. Writing after [`Self::seal`] is rejected with
    /// [`crate::error::Error::CarrierSealed`].
    fn write_plaintext(&mut self, plaintext: &[u8]) -> Result<()>;

    /// Finalize the carrier so no further writes or size changes are accepted,
    /// and record the state needed to verify readback.
    fn seal(&mut self) -> Result<()>;

    /// Read the sealed plaintext back for re-encryption.
    ///
    /// Reading before [`Self::seal`] is rejected with
    /// [`crate::error::Error::CarrierNotSealed`]. Any readback integrity failure
    /// maps to [`crate::error::Error::CarrierReadbackMismatch`]. The returned
    /// [`SecretBuf`] is erased on drop.
    fn readback(&mut self) -> Result<SecretBuf>;

    /// Seal the carrier and read the plaintext back in one step.
    fn seal_and_readback(&mut self) -> Result<SecretBuf> {
        self.seal()?;
        self.readback()
    }
}
