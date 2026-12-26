//! End-to-end `edit` subcommand: unlock, carrier handoff, external editor and
//! re-encryption with a fresh nonce and incremented generation.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::id as process_id;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::Args;
use sealedit_carrier::memfd::MemfdCarrier;
use sealedit_core::carrier::Carrier;
use sealedit_core::content::{ContentAead, aead_from_id, nonce_len};
use sealedit_core::error::{Error, Result};
use sealedit_core::header::{FileHeader, HEADER_PREFIX_LEN};
use sealedit_core::hkdf::{derive_node_key, walk_tree};
use sealedit_core::keystore::Keystore;
use sealedit_core::secret::{SecretBuf, SecretBytes, SecretStr};
use sealedit_core::seed::ConfigSeedTree;
use sealedit_core::slot::{ARGON2_KEY_LEN, Slot};
use sealedit_editor::{EditorError, EditorSession, EditorSpec};
use sealedit_platform::PlatformCapabilities;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Arguments for the `edit` subcommand.
#[derive(Debug, Args)]
pub struct EditArgs {
    /// Encrypted file to edit.
    pub file: PathBuf,

    /// Keystore holding the password-wrapped root key.
    #[arg(long)]
    pub keystore: PathBuf,

    /// Read the password from this file instead of standard input.
    #[arg(long)]
    pub password_file: Option<PathBuf>,

    /// External editor command (defaults to SEALEDIT_EDITOR, VISUAL or EDITOR).
    #[arg(long)]
    pub editor: Option<String>,
}

/// Run the `edit` subcommand with injected platform capabilities.
pub fn run(args: EditArgs, capabilities: &PlatformCapabilities) -> Result<()> {
    let password = read_password(args.password_file.as_deref())?;
    let editor = match args.editor {
        Some(spec) => EditorSpec::parse(&spec).map_err(map_editor_error)?,
        None => EditorSpec::from_env().map_err(map_editor_error)?,
    };

    edit_with_editor(
        &args.file,
        &args.keystore,
        &password,
        editor,
        capabilities,
        |session, carrier_path| {
            let mut child = session.spawn(carrier_path).map_err(map_editor_error)?;
            session.wait(&mut child).map_err(map_editor_error)
        },
    )
}

/// Execute one full edit session with a caller-supplied editor driver.
///
/// The driver receives the validated [`EditorSession`] and the carrier link
/// path inside the session's isolated tmpdir. Production supplies an editor
/// process spawn; tests supply a deterministic carrier rewrite.
pub fn edit_with_editor<E>(
    file: &Path,
    keystore_path: &Path,
    password: &SecretStr,
    editor: EditorSpec,
    capabilities: &PlatformCapabilities,
    drive_editor: E,
) -> Result<()>
where
    E: FnOnce(&EditorSession, &Path) -> Result<()>,
{
    // Hold the sidecar lock across the whole session, including the final
    // rename, so another process cannot edit the same file concurrently.
    let _lock = capabilities.try_lock_file(sidecar_lock_path(file))?;

    password.with_password(|text| capabilities.memory_locker().lock(text.as_bytes()))?;

    let keystore_bytes = fs::read(keystore_path)?;
    let keystore = Keystore::from_bytes(&keystore_bytes)?;
    let root_key = unlock_root_key(&keystore, password)?;
    capabilities.memory_locker().lock(root_key.as_bytes())?;

    let file_bytes = fs::read(file)?;
    let (header, aad, body) = split_file(&file_bytes)?;
    let aead = aead_from_id(header.aead_id())?;

    let mut tree = ConfigSeedTree::new();
    tree.insert(*header.parent_seed(), None);
    let parent_key = walk_tree(&root_key, &tree, header.parent_seed())?;
    let content_key = derive_node_key(&parent_key, header.leaf_seed());
    capabilities.memory_locker().lock(content_key.as_bytes())?;

    let plaintext = aead.decrypt(&content_key, header.content_nonce(), aad, body)?;
    let mut carrier = MemfdCarrier::new()?;
    carrier.write_plaintext(plaintext.as_slice())?;
    drop(plaintext);

    let session = EditorSession::new(&editor).map_err(map_editor_error)?;
    let child_target = carrier_target_for_child(&carrier);
    let carrier_link = session
        .carrier_link(&child_target)
        .map_err(map_editor_error)?;
    drive_editor(&session, &carrier_link)?;

    let edited = carrier.seal_and_readback()?;
    drop(carrier);

    let next_generation = header.generation().checked_add(1).ok_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "file generation overflow",
        ))
    })?;
    let nonce = aead.random_nonce();
    let new_header = FileHeader::new(
        header.aead_id(),
        next_generation,
        *header.parent_seed(),
        *header.leaf_seed(),
        nonce.clone(),
    )?;
    let new_aad = new_header.to_bytes();
    let new_body = aead.encrypt(&content_key, &nonce, &new_aad, edited.as_slice())?;
    drop(edited);

    write_replacement(file, &new_aad, &new_body)?;

    capabilities
        .memory_locker()
        .unlock(content_key.as_bytes())?;
    capabilities.memory_locker().unlock(root_key.as_bytes())?;
    password.with_password(|text| capabilities.memory_locker().unlock(text.as_bytes()))?;
    Ok(())
}

fn read_password(password_file: Option<&Path>) -> Result<SecretStr> {
    let mut line = String::new();
    match password_file {
        Some(path) => {
            io::BufReader::new(fs::File::open(path)?).read_line(&mut line)?;
        }
        None => {
            io::stdin().lock().read_line(&mut line)?;
        }
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(SecretStr::new(line))
}

fn map_editor_error(err: EditorError) -> Error {
    match err {
        EditorError::Core(err) => err,
        other => Error::Io(io::Error::other(other)),
    }
}

fn unlock_root_key(
    keystore: &Keystore,
    password: &SecretStr,
) -> Result<SecretBytes<ARGON2_KEY_LEN>> {
    for slot in keystore.slots() {
        let credential = password.with_password(|text| {
            let mut buf = SecretBuf::with_capacity(text.len());
            buf.append(text.as_bytes())
                .expect("password fits reserved capacity");
            buf
        });
        match slot.unwrap(credential) {
            Ok(root) => {
                let bytes: [u8; ARGON2_KEY_LEN] =
                    root.as_slice().try_into().map_err(|_| Error::AuthFailed)?;
                return Ok(SecretBytes::new(bytes));
            }
            Err(Error::AuthFailed) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(Error::AuthFailed)
}

/// Split a complete encrypted file into its parsed header, AAD/header bytes
/// and body (`ciphertext || tag`).
fn split_file(bytes: &[u8]) -> Result<(FileHeader, &[u8], &[u8])> {
    let aead_id = bytes.get(8).ok_or(Error::InvalidHeaderLen {
        expected: HEADER_PREFIX_LEN,
        actual: bytes.len(),
    })?;
    let header_len = HEADER_PREFIX_LEN + nonce_len(*aead_id)?;
    let aad = bytes.get(..header_len).ok_or(Error::InvalidHeaderLen {
        expected: header_len,
        actual: bytes.len(),
    })?;
    let header = FileHeader::from_bytes(aad)?;
    let body = bytes.get(header_len..).ok_or(Error::InvalidHeaderLen {
        expected: header_len,
        actual: bytes.len(),
    })?;
    Ok((header, aad, body))
}

/// Sidecar lock path that survives atomic replacement of `file`.
fn sidecar_lock_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// Path an editor process can open to reach the CLOEXEC memfd.
///
/// `/proc/self/fd/N` would resolve against the editor's own fd table, so the
/// symlink inside the isolated tmpdir points at this process's fd instead.
fn carrier_target_for_child(carrier: &MemfdCarrier) -> PathBuf {
    let fd = carrier
        .editor_path()
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.parse::<u32>().ok())
        .expect("memfd carrier path ends with a numeric fd");
    PathBuf::from(format!("/proc/{}/fd/{fd}", process_id()))
}

fn write_replacement(file: &Path, aad: &[u8], body: &[u8]) -> Result<()> {
    let parent = file.parent().unwrap_or_else(|| Path::new("."));
    let mut name = file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("sealedit")
        .to_owned();
    name.push_str(&format!(
        ".{}.{}.tmp",
        process_id(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let temp_path = parent.join(name);

    let written = (|| -> Result<()> {
        let mut temp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        temp.write_all(aad)?;
        temp.write_all(body)?;
        temp.sync_all()?;
        Ok(())
    })();
    if let Err(err) = written {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp_path, file) {
        let _ = fs::remove_file(&temp_path);
        return Err(Error::Io(err));
    }
    Ok(())
}
