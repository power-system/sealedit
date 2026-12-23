use sealedit_core::secret::{SecretBuf, SecretBytes, SecretStr};

#[test]
fn secret_bytes_32_roundtrip() {
    let key = SecretBytes::<32>::new([7u8; 32]);
    assert_eq!(key.as_bytes(), &[7u8; 32]);
}

#[test]
fn secret_bytes_supports_other_lengths() {
    let bytes = SecretBytes::<16>::new([9u8; 16]);
    assert_eq!(bytes.as_bytes(), &[9u8; 16]);
}

#[test]
fn with_password_scope_and_redacted_debug() {
    let secret = SecretStr::new("hunter2".to_owned());
    secret.with_password(|s| assert_eq!(s, "hunter2"));
    let debug = format!("{:?}", secret);
    assert_eq!(debug, "SecretStr([REDACTED])");
    assert!(!debug.contains("hunter2"));
    assert!(!debug.contains("::"));
    assert!(!debug.contains('<'));
}

#[test]
fn secret_buf_never_reallocates() {
    let mut buf = SecretBuf::with_capacity(64);
    let capacity = buf.capacity();
    assert!(capacity >= 64);
    buf.append(b"sealedit").unwrap();
    assert_eq!(buf.as_slice(), b"sealedit");
    assert_eq!(buf.capacity(), capacity, "reallocation happened");
    assert_eq!(buf.len(), 8);
    assert!(buf.append(&[0u8; 57]).is_err());
    assert_eq!(buf.capacity(), capacity, "reallocation on overflow");
    assert_eq!(buf.as_slice(), b"sealedit");
}

#[test]
fn capacity_exceeded_is_debug() {
    assert_eq!(
        format!("{:?}", sealedit_core::secret::CapacityExceeded),
        "CapacityExceeded"
    );
}
