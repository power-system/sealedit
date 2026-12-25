use sealedit_core::carrier::Carrier;
use sealedit_core::error::{Error, Result};
use sealedit_core::secret::SecretBuf;

/// Minimal in-memory carrier used to test the trait's ordering contract.
struct RecordingCarrier {
    bytes: Vec<u8>,
    events: Vec<&'static str>,
    fail_seal: bool,
}

impl Carrier for RecordingCarrier {
    fn write_plaintext(&mut self, plaintext: &[u8]) -> Result<()> {
        self.events.push("write");
        self.bytes.extend_from_slice(plaintext);
        Ok(())
    }

    fn seal(&mut self) -> Result<()> {
        self.events.push("seal");
        if self.fail_seal {
            return Err(Error::Io(std::io::Error::other("seal failed")));
        }
        Ok(())
    }

    fn readback(&mut self) -> Result<SecretBuf> {
        self.events.push("readback");
        let mut out = SecretBuf::with_capacity(self.bytes.len());
        out.append(&self.bytes).expect("capacity");
        Ok(out)
    }
}

#[test]
fn default_seal_and_readback_seals_before_reading() {
    let mut carrier = RecordingCarrier {
        bytes: Vec::new(),
        events: Vec::new(),
        fail_seal: false,
    };
    carrier
        .write_plaintext(b"plaintext for editor")
        .expect("write");

    let readback = carrier
        .seal_and_readback()
        .expect("seal and readback succeeds");

    assert_eq!(readback.as_slice(), b"plaintext for editor");
    assert_eq!(carrier.events, ["write", "seal", "readback"]);
}

#[test]
fn default_seal_and_readback_does_not_read_after_seal_failure() {
    let mut carrier = RecordingCarrier {
        bytes: Vec::new(),
        events: Vec::new(),
        fail_seal: true,
    };
    carrier.write_plaintext(b"secret").expect("write");

    let result = carrier.seal_and_readback();
    assert!(matches!(result, Err(Error::Io(_))));
    assert_eq!(carrier.events, ["write", "seal"]);
}

#[test]
fn carrier_trait_is_object_safe_for_injection() {
    let mut carrier: Box<dyn Carrier> = Box::new(RecordingCarrier {
        bytes: Vec::new(),
        events: Vec::new(),
        fail_seal: false,
    });
    carrier.write_plaintext(b"box").expect("write");

    assert_eq!(
        carrier.seal_and_readback().expect("readback").as_slice(),
        b"box"
    );
}

#[test]
fn carrier_errors_display_readably() {
    assert_eq!(
        Error::PlaintextTooLarge {
            limit: 268_435_456,
            actual: 268_435_457,
        }
        .to_string(),
        "plaintext exceeds maximum size: limit 268435456 bytes, got 268435457 bytes"
    );
    assert_eq!(
        Error::CarrierSealed.to_string(),
        "plaintext carrier is already sealed"
    );
    assert_eq!(
        Error::CarrierNotSealed.to_string(),
        "plaintext carrier has not been sealed"
    );
    assert_eq!(
        Error::CarrierReadbackMismatch.to_string(),
        "plaintext carrier readback failed integrity check"
    );
}
