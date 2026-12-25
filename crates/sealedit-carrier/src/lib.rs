//! Platform plaintext carriers and editor handoff for `sealedit`.

#![expect(
    unsafe_code,
    reason = "libc memfd_create, fcntl seals and ftruncate FFI calls are confined to sealedit-carrier"
)]

#[cfg(target_os = "linux")]
pub mod memfd;
