//! End-to-end `reset-slot` subcommand: re-wrap the keystore root key with a
//! new password for one selected slot, leaving every other slot intact.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::id as process_id;
use std::sync::atomic::{AtomicU64, Ordering};

use sealedit_core::error::{Error, Result};
use sealedit_core::keystore::Keystore;
use sealedit_core::secret::{SecretBuf, SecretBytes, SecretStr};
use sealedit_core::slot::{
    ARGON2_KEY_LEN, Argon2Params, Argon2Slot, Argon2SlotAad, RegistrySlot, Slot,
};
use sealedit_platform::filelock::FileLock;
use sealedit_platform::{MemoryLocker, PlatformCapabilities};
use zeroize::Zeroize;

use crate::config::{CONFIG_FILE_NAME, Config, SlotDescriptionEntry};
use crate::init::default_config_dir;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Run `reset-slot` with interactive slot selection and no-echo prompts.
pub fn run(capabilities: &PlatformCapabilities) -> Result<()> {
    run_with_prompts(capabilities, select_slot_index, |prompt| {
        rpassword::prompt_password(prompt).map_err(Error::Io)
    })
}

/// Run `reset-slot` with injectable slot-selection and password prompts.
///
/// Production supplies stdin selection and `rpassword::prompt_password` for
/// no-echo terminal input; tests supply deterministic prompt readers.
pub fn run_with_prompts<S, P>(
    capabilities: &PlatformCapabilities,
    select_slot: S,
    prompt: P,
) -> Result<()>
where
    S: FnMut(&[SlotDescriptionEntry]) -> Result<u8>,
    P: FnMut(&str) -> Result<String>,
{
    let config_path = default_config_dir()?.join(CONFIG_FILE_NAME);
    run_with_config_and_prompts(&config_path, capabilities, select_slot, prompt)
}

/// Run `reset-slot` from an explicit config path with injectable prompts.
pub fn run_with_config_and_prompts<S, P>(
    config_path: &Path,
    capabilities: &PlatformCapabilities,
    mut select_slot: S,
    mut prompt: P,
) -> Result<()>
where
    S: FnMut(&[SlotDescriptionEntry]) -> Result<u8>,
    P: FnMut(&str) -> Result<String>,
{
    let config = Config::load(config_path)?;
    let keystore_path = config.keystore.clone();
    // Hold the sidecar lock until after the atomic replacement so two resets
    // cannot race on the same keystore.
    let _lock = KeystoreLock::acquire(capabilities, &keystore_path)?;

    let old_bytes = crate::read_file(&keystore_path)?;
    let keystore = Keystore::from_bytes(&old_bytes)?;
    config.validate_against_keystore(&keystore)?;

    let index = select_slot(&config.slots)?;
    if usize::from(index) >= keystore.slots().len()
        || config
            .slots
            .get(usize::from(index))
            .is_none_or(|entry| entry.slot_index != index)
    {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("slot index {index} is out of range"),
        )));
    }

    let replacement = reset_slot(&keystore, index, capabilities, &mut prompt)?;

    // Only the selected slot changes; header fields (revision, slot_count) and
    // all other slots are copied verbatim so their AAD authentication stays
    // valid under the frozen v1 format.
    let header = *keystore.header();
    let mut new_bytes = header.to_bytes();
    for (position, slot) in keystore.slots().iter().enumerate() {
        if position == usize::from(index) {
            new_bytes.extend_from_slice(&replacement.to_bytes());
        } else {
            new_bytes.extend_from_slice(&slot.to_bytes());
        }
    }
    Keystore::from_bytes(&new_bytes)?;
    replace_keystore(&keystore_path, &new_bytes)?;

    eprintln!("Reset slot {index} in {}", keystore_path.display());
    Ok(())
}

/// Prompt the user to choose one slot by index from its description list.
fn select_slot_index(slots: &[SlotDescriptionEntry]) -> Result<u8> {
    for entry in slots {
        eprintln!("[{}] {}", entry.slot_index, entry.description);
    }
    eprint!("Select slot index to reset: ");
    io::stderr().flush()?;
    read_slot_index(slots, &mut io::stdin().lock())
}

/// Parse and validate a slot index from `reader` against `slots`.
fn read_slot_index<R: BufRead>(slots: &[SlotDescriptionEntry], reader: &mut R) -> Result<u8> {
    loop {
        let mut answer = String::new();
        let read = reader.read_line(&mut answer)?;
        if read == 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "no slot index provided",
            )));
        }
        match answer.trim().parse::<u8>() {
            Ok(index) if slots.iter().any(|entry| entry.slot_index == index) => return Ok(index),
            _ => {
                let max = slots.len().saturating_sub(1);
                eprintln!("Enter a slot index between 0 and {max}: ");
            }
        }
    }
}

/// Dispatch slot reset by the selected slot's scheme.
fn reset_slot<P>(
    keystore: &Keystore,
    index: u8,
    capabilities: &PlatformCapabilities,
    prompt: &mut P,
) -> Result<RegistrySlot>
where
    P: FnMut(&str) -> Result<String>,
{
    let slot = keystore.slots().get(usize::from(index)).ok_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("slot index {index} is out of range"),
        ))
    })?;
    match slot {
        RegistrySlot::Argon2(slot) => Ok(RegistrySlot::Argon2(reset_argon2_slot(
            slot,
            index,
            capabilities,
            prompt,
        )?)),
    }
}

/// Reset an Argon2 password slot in one step: recover the root key with the old
/// password, then wrap that same root key with the new password.
fn reset_argon2_slot<P>(
    slot: &Argon2Slot,
    index: u8,
    capabilities: &PlatformCapabilities,
    prompt: &mut P,
) -> Result<Argon2Slot>
where
    P: FnMut(&str) -> Result<String>,
{
    let mut old_password = SecretStr::new(prompt(&format!("Old password for slot {index}: "))?);
    let mut new_password = SecretStr::new(prompt(&format!("New password for slot {index}: "))?);
    let mut confirm_password = SecretStr::new(prompt("Confirm new password: ")?);

    let new_is_empty = new_password.with_password(str::is_empty);
    let matches =
        new_password.with_password(|new| confirm_password.with_password(|confirm| new == confirm));
    confirm_password.zeroize();
    if new_is_empty {
        new_password.zeroize();
        old_password.zeroize();
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty password is not allowed",
        )));
    }
    if !matches {
        new_password.zeroize();
        old_password.zeroize();
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passwords do not match",
        )));
    }

    let root_key = old_password.with_password(|text| {
        let _guard = MlockGuard::lock(capabilities.memory_locker(), text.as_bytes())?;
        slot.unwrap(credential_from_str(text))
    })?;
    old_password.zeroize();
    let bytes: [u8; ARGON2_KEY_LEN] = root_key
        .as_slice()
        .try_into()
        .map_err(|_| Error::AuthFailed)?;
    let root_key = SecretBytes::<ARGON2_KEY_LEN>::new(bytes);
    capabilities.memory_locker().lock(root_key.as_bytes())?;

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rand::fill(&mut salt);
    rand::fill(&mut nonce);
    let aad = Argon2SlotAad {
        header: slot.aad().header,
        nonce,
        salt,
        params: Argon2Params::default(),
    };

    // Unlock before moving the zeroizing root key into the slot constructor;
    // the constructor drops and erases it when done.
    capabilities.memory_locker().unlock(root_key.as_bytes())?;
    let replacement = new_password.with_password(|text| {
        let _guard = MlockGuard::lock(capabilities.memory_locker(), text.as_bytes())?;
        Argon2Slot::new(credential_from_str(text), root_key, aad)
    });
    new_password.zeroize();
    replacement
}

/// Copy password bytes once into a fixed-capacity, zeroizing buffer.
fn credential_from_str(text: &str) -> SecretBuf {
    let mut buf = SecretBuf::with_capacity(text.len());
    buf.append(text.as_bytes())
        .expect("password fits reserved capacity");
    buf
}

/// Scope guard that unlocks a locked memory region on drop.
struct MlockGuard<'a> {
    bytes: &'a [u8],
    locker: &'a dyn MemoryLocker,
}

impl<'a> MlockGuard<'a> {
    fn lock(locker: &'a dyn MemoryLocker, bytes: &'a [u8]) -> Result<Self> {
        locker.lock(bytes)?;
        Ok(Self { bytes, locker })
    }
}

impl Drop for MlockGuard<'_> {
    fn drop(&mut self) {
        let _ = self.locker.unlock(self.bytes);
    }
}

/// Exclusive sidecar lock that removes its lock file when the reset finishes.
struct KeystoreLock {
    path: PathBuf,
    _lock: FileLock,
}

impl KeystoreLock {
    fn acquire(capabilities: &PlatformCapabilities, keystore: &Path) -> Result<Self> {
        let path = sidecar_lock_path(keystore);
        let lock = capabilities.try_lock_file(&path).map_err(|err| match err {
            Error::Io(io_err) => crate::io_error_with_path(keystore, io_err),
            other => other,
        })?;
        Ok(Self { path, _lock: lock })
    }
}

impl Drop for KeystoreLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn sidecar_lock_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// Write `bytes` to a private temporary file, sync it, then atomically
/// replace `path`. On any failure `path` is untouched and the temporary file
/// is removed.
fn replace_keystore(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("keystore.bin");
    let temp_path = parent.join(format!(
        ".{name}.{}.{}.tmp",
        process_id(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));

    let written = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut temp = options.open(&temp_path)?;
        temp.write_all(bytes)?;
        temp.sync_all()?;
        Ok(())
    })();
    if let Err(err) = written {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(crate::io_error_with_path(path, err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn descriptions() -> Vec<SlotDescriptionEntry> {
        vec![
            SlotDescriptionEntry {
                slot_index: 0,
                slot_type: 1,
                description: "Argon2id password slot".to_owned(),
            },
            SlotDescriptionEntry {
                slot_index: 1,
                slot_type: 1,
                description: "Backup Argon2id password slot".to_owned(),
            },
        ]
    }

    #[test]
    fn read_slot_index_accepts_valid_indices_and_rejects_bad_input() {
        let slots = descriptions();
        assert_eq!(
            read_slot_index(&slots, &mut Cursor::new(b"1\n")).expect("valid index"),
            1
        );
        assert_eq!(
            read_slot_index(&slots, &mut Cursor::new(b" 0 \n")).expect("trimmed index"),
            0
        );
        for input in [b"abc\n".as_slice(), b"2\n", b"\n", b"-1\n", b"255\n"] {
            let mut data = input.to_vec();
            data.extend_from_slice(b"1\n");
            let mut cursor = Cursor::new(data);
            assert_eq!(
                read_slot_index(&slots, &mut cursor).expect("recovers after invalid input"),
                1
            );
        }
        assert!(matches!(
            read_slot_index(&slots, &mut Cursor::new(b"")),
            Err(Error::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof
        ));
    }
}
