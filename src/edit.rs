//! End-to-end `edit` subcommand: unlock, carrier handoff, external editor and
//! re-encryption with a fresh nonce and incremented generation.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::id as process_id;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::Args;
use sealedit_carrier::memfd::MemfdCarrier;
use sealedit_core::carrier::Carrier;
use sealedit_core::content::{ContentAead, aead_from_id, nonce_len};
use sealedit_core::error::{Error, Result};
use sealedit_core::header::{FileHeader, HEADER_PREFIX_LEN, SEED_LEN};
use sealedit_core::hkdf::{derive_node_key, walk_tree};
use sealedit_core::keystore::Keystore;
use sealedit_core::secret::{SecretBuf, SecretBytes, SecretStr};
use sealedit_core::slot::{ARGON2_KEY_LEN, Slot};
use sealedit_editor::{EditorError, EditorSession, EditorSpec};
use sealedit_platform::PlatformCapabilities;
use sealedit_platform::filelock::FileLock;

use crate::config::{CONFIG_FILE_NAME, Config};
use crate::init::default_config_dir;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Content AEAD used when creating a new encrypted file.
const NEW_FILE_AEAD_ID: u8 = 0x01;

/// Suffix required on encrypted files and stripped from editor-facing names.
const SEALED_SUFFIX: &str = ".sealed";

/// Initial generation written when creating a new encrypted file.
const INITIAL_GENERATION: u64 = 1;

/// Arguments for the `edit` subcommand.
#[derive(Debug, Args)]
pub struct EditArgs {
    /// Encrypted file to edit.
    pub file: PathBuf,

    /// External editor command (defaults to config `default_editor`, then
    /// SEALEDIT_EDITOR, VISUAL or EDITOR).
    #[arg(long)]
    pub editor: Option<String>,
}

/// Run the `edit` subcommand with a secure no-echo password prompt.
pub fn run(args: EditArgs, capabilities: &PlatformCapabilities) -> Result<()> {
    run_with_prompt(&args, capabilities, || {
        rpassword::prompt_password("Password: ").map_err(Error::Io)
    })
}

/// Run the `edit` subcommand with an injectable password prompt.
///
/// Production supplies `rpassword::prompt_password` for no-echo terminal
/// input; tests supply a deterministic password source.
pub fn run_with_prompt<P>(
    args: &EditArgs,
    capabilities: &PlatformCapabilities,
    prompt: P,
) -> Result<()>
where
    P: FnMut() -> Result<String>,
{
    let config_path = default_config_dir()?.join(CONFIG_FILE_NAME);
    run_with_config_and_prompt(args, &config_path, capabilities, prompt)
}

/// Run `edit` from an explicit config file path with an injectable password
/// prompt, so callers can test config loading without global environment state.
pub fn run_with_config_and_prompt<P>(
    args: &EditArgs,
    config_path: &Path,
    capabilities: &PlatformCapabilities,
    mut prompt: P,
) -> Result<()>
where
    P: FnMut() -> Result<String>,
{
    let config = Config::load(config_path)?;
    let editor = resolve_editor(args.editor.as_deref(), config.default_editor.as_deref())?;
    let password = SecretStr::new(prompt()?);

    edit_with_config(
        &args.file,
        &config,
        &password,
        editor,
        capabilities,
        |session, carrier_path| {
            let mut child = session.spawn(carrier_path).map_err(map_editor_error)?;
            session.wait(&mut child).map_err(map_editor_error)
        },
    )
}

/// Resolve the editor from `--editor`, config `default_editor` or environment
/// variables. An explicitly selected source is validated against the editor
/// rule table without falling back to another source.
fn resolve_editor(cli_editor: Option<&str>, config_editor: Option<&str>) -> Result<EditorSpec> {
    let spec = if let Some(command) = cli_editor {
        EditorSpec::parse(command).map_err(map_editor_error)?
    } else if let Some(command) = config_editor {
        EditorSpec::parse(command).map_err(map_editor_error)?
    } else {
        EditorSpec::from_env().map_err(map_editor_error)?
    };
    sealedit_editor::rules::validate_spec(&spec).map_err(map_editor_error)?;
    Ok(spec)
}

/// Execute one full edit session with a caller-supplied editor driver.
///
/// The driver receives the validated [`EditorSession`] and the carrier link
/// path inside the session's isolated tmpdir. Production supplies an editor
/// process spawn; tests supply a deterministic carrier rewrite.
///
/// After a successful edit, a target whose basename lacks `.sealed` is renamed
/// to `<name>.sealed`; the editor sees the basename with `.sealed` stripped.
pub fn edit_with_config<E>(
    file: &Path,
    config: &Config,
    password: &SecretStr,
    editor: EditorSpec,
    capabilities: &PlatformCapabilities,
    drive_editor: E,
) -> Result<()>
where
    E: FnOnce(&EditorSession, &Path) -> Result<()>,
{
    let sealed_path = sealed_path_for(file);
    let mut migration_source = if sealed_path.as_path() != file {
        Some(file.to_path_buf())
    } else {
        None
    };

    // Hold the sidecar lock across the whole session, including the final
    // rename, so another process cannot edit the same file concurrently.
    let _lock = SidecarLock::acquire(capabilities, &sealed_path)?;

    password.with_password(|text| capabilities.memory_locker().lock(text.as_bytes()))?;

    let keystore_bytes = crate::read_file(&config.keystore)?;
    let keystore = Keystore::from_bytes(&keystore_bytes)?;
    config.validate_against_keystore(&keystore)?;
    let root_key = unlock_root_key(&keystore, config.default_slot, password)?;
    capabilities.memory_locker().lock(root_key.as_bytes())?;

    let existing = match fs::read(file) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound && migration_source.is_some() => {
            match fs::read(&sealed_path) {
                Ok(bytes) => {
                    migration_source = None;
                    Some(bytes)
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => return Err(crate::io_error_with_path(&sealed_path, err)),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(crate::io_error_with_path(file, err)),
    };

    if migration_source.is_some() && sealed_path.exists() {
        return Err(crate::io_error_with_path(
            &sealed_path,
            io::Error::new(io::ErrorKind::AlreadyExists, "sealed target already exists"),
        ));
    }

    let tree = config.seed_tree()?;
    let editor_file_name = editor_file_name(file);
    let content_key;
    let mut carrier;
    let (next_generation, parent_seed, leaf_seed, aead_id) = match existing {
        Some(file_bytes) => {
            let (header, aad, body) = split_file(&file_bytes)?;
            let aead = aead_from_id(header.aead_id())?;
            let parent_key = walk_tree(&root_key, &tree, header.parent_seed())?;
            content_key = derive_node_key(&parent_key, header.leaf_seed());
            capabilities.memory_locker().lock(content_key.as_bytes())?;

            let plaintext = aead.decrypt(&content_key, header.content_nonce(), aad, body)?;
            carrier = MemfdCarrier::new_named(editor_file_name)?;
            carrier.write_plaintext(plaintext.as_slice())?;
            drop(plaintext);

            let next_generation = header.generation().checked_add(1).ok_or_else(|| {
                Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "file generation overflow",
                ))
            })?;
            (
                next_generation,
                *header.parent_seed(),
                *header.leaf_seed(),
                header.aead_id(),
            )
        }
        None => {
            let parent_seed = config.default_seed()?;
            let parent_key = walk_tree(&root_key, &tree, &parent_seed)?;
            let mut leaf_seed = [0u8; SEED_LEN];
            rand::fill(&mut leaf_seed);
            content_key = derive_node_key(&parent_key, &leaf_seed);
            capabilities.memory_locker().lock(content_key.as_bytes())?;
            carrier = MemfdCarrier::new_named(editor_file_name)?;
            (INITIAL_GENERATION, parent_seed, leaf_seed, NEW_FILE_AEAD_ID)
        }
    };

    let session = EditorSession::new(&editor).map_err(map_editor_error)?;
    let child_target = carrier_target_for_child(&carrier);
    let carrier_link = session
        .carrier_link_named(&child_target, editor_file_name)
        .map_err(map_editor_error)?;
    drive_editor(&session, &carrier_link)?;

    let edited = carrier.seal_and_readback()?;
    drop(carrier);

    let aead = aead_from_id(aead_id)?;
    let nonce = aead.random_nonce();
    let new_header = FileHeader::new(
        aead_id,
        next_generation,
        parent_seed,
        leaf_seed,
        nonce.clone(),
    )?;
    let new_aad = new_header.to_bytes();
    let new_body = aead.encrypt(&content_key, &nonce, &new_aad, edited.as_slice())?;
    drop(edited);

    write_replacement(&sealed_path, &new_aad, &new_body)?;
    if let Some(source) = migration_source {
        match fs::remove_file(&source) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(crate::io_error_with_path(&source, err)),
        }
    }

    capabilities
        .memory_locker()
        .unlock(content_key.as_bytes())?;
    capabilities.memory_locker().unlock(root_key.as_bytes())?;
    password.with_password(|text| capabilities.memory_locker().unlock(text.as_bytes()))?;
    Ok(())
}

pub(crate) fn map_editor_error(err: EditorError) -> Error {
    match err {
        EditorError::Core(err) => err,
        other => Error::Io(io::Error::other(other)),
    }
}

fn unlock_root_key(
    keystore: &Keystore,
    default_slot: u8,
    password: &SecretStr,
) -> Result<SecretBytes<ARGON2_KEY_LEN>> {
    let slot = keystore
        .slots()
        .get(usize::from(default_slot))
        .ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("default slot {default_slot} is out of range"),
            ))
        })?;
    let credential = password.with_password(|text| {
        let mut buf = SecretBuf::with_capacity(text.len());
        buf.append(text.as_bytes())
            .expect("password fits reserved capacity");
        buf
    });
    let root = slot.unwrap(credential)?;
    let bytes: [u8; ARGON2_KEY_LEN] = root.as_slice().try_into().map_err(|_| Error::AuthFailed)?;
    Ok(SecretBytes::new(bytes))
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

/// Exclusive sidecar lock that removes its lock file when the session ends.
///
/// The file is unlinked in `Drop` while the lock descriptor is still held;
/// `FileLock` is dropped after the `Drop` body returns.
struct SidecarLock {
    path: PathBuf,
    _lock: FileLock,
}

impl SidecarLock {
    fn acquire(capabilities: &PlatformCapabilities, file: &Path) -> Result<Self> {
        let path = sidecar_lock_path(file);
        let lock = capabilities.try_lock_file(&path).map_err(|err| match err {
            Error::Io(io_err) => crate::io_error_with_path(file, io_err),
            other => other,
        })?;
        Ok(Self { path, _lock: lock })
    }
}

impl Drop for SidecarLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Sidecar lock path that survives atomic replacement of `file`.
fn sidecar_lock_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// Return the encrypted path, appending `.sealed` when it is missing.
fn sealed_path_for(file: &Path) -> PathBuf {
    let has_suffix = file
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(SEALED_SUFFIX));
    if has_suffix {
        return file.to_path_buf();
    }
    let mut sealed = file.as_os_str().to_os_string();
    sealed.push(SEALED_SUFFIX);
    PathBuf::from(sealed)
}

/// Editor-facing basename with the trailing `.sealed` suffix stripped.
fn editor_file_name(file: &Path) -> &str {
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("plaintext");
    let stripped = name.strip_suffix(SEALED_SUFFIX).unwrap_or(name);
    if stripped.is_empty() {
        "plaintext"
    } else {
        stripped
    }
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
