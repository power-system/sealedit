//! Linux memfd-backed plaintext carrier.
//!
//! Plaintext lives only in an anonymous memfd; no heap copy is retained by the
//! carrier. Once editing finishes, the descriptor is sealed against writes and
//! resizing before readback.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use sealedit_core::carrier::Carrier;
use sealedit_core::error::{Error, Result};
use sealedit_core::secret::{SecretBuf, SecretBytes};
use sealedit_core::types::MAX_PLAINTEXT_BYTES;

const CHUNK_LEN: usize = 64 * 1024;
const DIGEST_LEN: usize = 32;

static NEXT_CARRIER_ID: AtomicU64 = AtomicU64::new(0);

/// Bounded plaintext carrier backed by a `memfd_create` descriptor.
///
/// The descriptor is CLOEXEC; editors receive it through explicit handoff by
/// `sealedit-editor` spawn rules or an inherited duplicate. Implemented only on
/// Linux, where `memfd_create` and file seals are available.
pub struct MemfdCarrier {
    file: File,
    len: u64,
    sealed: bool,
    digest: Option<SecretBytes<DIGEST_LEN>>,
}

impl MemfdCarrier {
    /// Create an empty, sealable anonymous memory file.
    pub fn new() -> Result<Self> {
        Self::new_named("plaintext")
    }

    /// Create an empty, sealable anonymous memory file for `editor_name`.
    ///
    /// The memfd name includes the editor-facing filename while retaining the
    /// PID and a per-process counter so concurrent sessions stay distinct.
    pub fn new_named(editor_name: &str) -> Result<Self> {
        let name = memfd_name(editor_name);
        // SAFETY: `name` is a valid NUL-terminated C string and
        // `memfd_create` only reads it for the duration of the call.
        let fd = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if fd < 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `memfd_create` returned a fresh owned descriptor on success.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            file: File::from(owned),
            len: 0,
            sealed: false,
            digest: None,
        })
    }

    /// Path an inherited editor process can open to reach the plaintext.
    ///
    /// The file descriptor is CLOEXEC in this process, so the editor must be
    /// spawned with the descriptor explicitly inherited at the same number.
    pub fn editor_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    /// Hash the carrier contents in bounded stack chunks without creating a
    /// heap copy of the plaintext.
    fn hash_contents(&mut self) -> Result<[u8; DIGEST_LEN]> {
        self.file.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha256::new();
        let mut chunk = Zeroizing::new([0u8; CHUNK_LEN]);
        let mut remaining = self.len;

        while remaining > 0 {
            let want = chunk_len(remaining);
            self.file.read_exact(&mut chunk[..want])?;
            hasher.update(&chunk[..want]);
            remaining -= want as u64;
        }

        let output = hasher.finalize();
        let mut digest = [0u8; DIGEST_LEN];
        digest.copy_from_slice(&output);
        Ok(digest)
    }
}

impl Carrier for MemfdCarrier {
    fn write_plaintext(&mut self, plaintext: &[u8]) -> Result<()> {
        if self.sealed {
            return Err(Error::CarrierSealed);
        }
        let incoming = u64::try_from(plaintext.len()).unwrap_or(u64::MAX);
        let Some(total) = self.len.checked_add(incoming) else {
            return Err(Error::PlaintextTooLarge {
                limit: MAX_PLAINTEXT_BYTES,
                actual: u64::MAX,
            });
        };
        if total > MAX_PLAINTEXT_BYTES {
            return Err(Error::PlaintextTooLarge {
                limit: MAX_PLAINTEXT_BYTES,
                actual: total,
            });
        }

        self.file.write_all(plaintext)?;
        self.len = total;
        Ok(())
    }

    fn seal(&mut self) -> Result<()> {
        if self.sealed {
            return Err(Error::CarrierSealed);
        }
        // The editor may have grown or shrunk the memfd through the handed-off
        // path, so adopt the on-disk length and re-check the hard bound.
        let actual_len = self.file.metadata()?.len();
        if actual_len > MAX_PLAINTEXT_BYTES {
            return Err(Error::PlaintextTooLarge {
                limit: MAX_PLAINTEXT_BYTES,
                actual: actual_len,
            });
        }
        self.len = actual_len;
        let digest = self.hash_contents()?;

        // SAFETY: `self.file` owns a live memfd created with
        // `MFD_ALLOW_SEALING`, and the seal bits are `c_int` values.
        let status = unsafe {
            libc::fcntl(
                self.file.as_raw_fd(),
                libc::F_ADD_SEALS,
                libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL,
            )
        };
        if status != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }

        self.digest = Some(SecretBytes::new(digest));
        self.sealed = true;
        Ok(())
    }

    fn readback(&mut self) -> Result<SecretBuf> {
        if !self.sealed {
            return Err(Error::CarrierNotSealed);
        }
        let capacity = usize::try_from(self.len).unwrap_or(usize::MAX);
        let mut plaintext = SecretBuf::with_capacity(capacity);
        self.file.seek(SeekFrom::Start(0))?;

        let mut hasher = Sha256::new();
        let mut chunk = Zeroizing::new([0u8; CHUNK_LEN]);
        let mut remaining = self.len;
        while remaining > 0 {
            let want = chunk_len(remaining);
            self.file.read_exact(&mut chunk[..want])?;
            hasher.update(&chunk[..want]);
            plaintext
                .append(&chunk[..want])
                .expect("capacity reserved for sealed length");
            remaining -= want as u64;
        }

        let output = hasher.finalize();
        let expected = self
            .digest
            .as_ref()
            .expect("sealed carrier has a digest")
            .as_bytes();
        if output.len() != expected.len()
            || output
                .iter()
                .zip(expected.iter())
                .fold(0u8, |diff, (a, b)| diff | (a ^ b))
                != 0
        {
            return Err(Error::CarrierReadbackMismatch);
        }

        Ok(plaintext)
    }
}

impl Drop for MemfdCarrier {
    fn drop(&mut self) {
        if self.sealed {
            return;
        }
        // SAFETY: `self.file` owns a live unsealed memfd; truncating discards
        // plaintext pages before the last descriptor is closed.
        let _ = unsafe { libc::ftruncate(self.file.as_raw_fd(), 0) };
    }
}

fn memfd_name(editor_name: &str) -> CString {
    const MAX_MEMFD_NAME_BYTES: usize = 249;
    const PREFIX: &str = "sealedit-";

    let mut label: String = editor_name
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '/' | '\\') {
                '_'
            } else {
                ch
            }
        })
        .collect();
    if label.is_empty() {
        label.push_str("plaintext");
    }

    let suffix = format!(
        "-{}-{}",
        std::process::id(),
        NEXT_CARRIER_ID.fetch_add(1, Ordering::Relaxed)
    );
    let max_label = MAX_MEMFD_NAME_BYTES.saturating_sub(PREFIX.len() + suffix.len());
    if label.len() > max_label {
        let mut cut = max_label;
        while !label.is_char_boundary(cut) {
            cut -= 1;
        }
        label.truncate(cut);
        if label.is_empty() {
            label.push_str("plaintext");
        }
    }

    CString::new(format!("{PREFIX}{label}{suffix}")).expect("memfd name contains no NUL bytes")
}

fn chunk_len(remaining: u64) -> usize {
    usize::try_from(remaining.min(CHUNK_LEN as u64)).expect("chunk fits usize")
}

#[cfg(test)]
mod tests {
    use super::MemfdCarrier;
    use sealedit_core::carrier::Carrier;
    use sealedit_core::error::Error;
    use sealedit_core::secret::SecretBytes;
    use sealedit_core::types::MAX_PLAINTEXT_BYTES;

    #[test]
    fn carriers_receive_distinct_memfd_names() {
        let first = MemfdCarrier::new().expect("first carrier");
        let second = MemfdCarrier::new().expect("second carrier");

        assert_ne!(first.editor_path(), second.editor_path());
        let first_name = std::fs::read_link(first.editor_path()).expect("first link");
        let second_name = std::fs::read_link(second.editor_path()).expect("second link");
        assert_ne!(first_name, second_name);
        assert!(first_name.to_string_lossy().contains("sealedit-plaintext-"));
    }

    #[test]
    fn named_carrier_uses_editor_facing_filename() {
        let carried = MemfdCarrier::new_named("notes.md").expect("named carrier");
        let name = std::fs::read_link(carried.editor_path()).expect("memfd name");
        let name = name.to_string_lossy();

        assert!(
            name.contains("sealedit-notes.md-"),
            "memfd name must include editor filename, got {name}"
        );
        assert!(
            !name.contains(".sealed"),
            "memfd name must not include sealed suffix, got {name}"
        );
    }

    #[test]
    fn exact_max_plaintext_boundary_is_accepted_and_next_byte_rejected() {
        let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
        carrier.len = MAX_PLAINTEXT_BYTES - 2;

        carrier.write_plaintext(b"ab").expect("exact limit write");
        assert_eq!(carrier.len, MAX_PLAINTEXT_BYTES);

        let err = carrier
            .write_plaintext(b"c")
            .expect_err("one byte over limit must be rejected");
        assert!(
            matches!(
                err,
                Error::PlaintextTooLarge { limit, actual }
                    if limit == MAX_PLAINTEXT_BYTES && actual == MAX_PLAINTEXT_BYTES + 1
            ),
            "unexpected over-limit error: {err:?}"
        );
        assert_eq!(carrier.len, MAX_PLAINTEXT_BYTES);
        assert_eq!(carrier.file.metadata().expect("metadata").len(), 2);
    }

    #[test]
    fn cumulative_length_overflow_is_rejected() {
        let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
        carrier.len = u64::MAX;

        assert!(matches!(
            carrier.write_plaintext(b"x"),
            Err(Error::PlaintextTooLarge { .. })
        ));
    }

    #[test]
    fn seal_rejects_editor_grown_plaintext_over_limit() {
        let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
        carrier
            .file
            .set_len(MAX_PLAINTEXT_BYTES + 1)
            .expect("grow memfd");

        assert!(matches!(
            carrier.seal(),
            Err(Error::PlaintextTooLarge { .. })
        ));
        assert!(!carrier.sealed);
    }

    #[test]
    fn readback_detects_digest_mismatch() {
        let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
        carrier
            .write_plaintext(b"checked")
            .expect("write plaintext");
        carrier.seal().expect("seal");
        carrier.digest = Some(SecretBytes::new([0u8; 32]));

        assert!(matches!(
            carrier.readback(),
            Err(Error::CarrierReadbackMismatch)
        ));
    }
}
