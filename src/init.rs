//! End-to-end `init` subcommand: create a fresh Argon2id keystore and config
//! file in a dedicated sealedit config directory.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use sealedit_core::error::{Error, Result};
use sealedit_core::header::SEED_LEN;
use sealedit_core::keystore::{Keystore, KeystoreHeader};
use sealedit_core::secret::{SecretBuf, SecretBytes, SecretStr};
use sealedit_core::slot::{
    ARGON2_KEY_LEN, ARGON2_SLOT_TYPE, Argon2Params, Argon2Slot, Argon2SlotAad, RegistrySlot,
    SlotHeader,
};
use sealedit_editor::{EditorError, EditorSpec};
use sealedit_platform::PlatformCapabilities;
use zeroize::Zeroize;

use crate::config::{CONFIG_FILE_NAME, Config, KEYSTORE_FILE_NAME, default_slot_descriptions};
use crate::edit::map_editor_error;

/// Default subdirectory name under the OS config directory.
const DEFAULT_DIR_NAME: &str = "sealedit";

/// Initial keystore revision and slot index.
const INITIAL_REVISION: u64 = 1;
const INITIAL_SLOT_INDEX: u8 = 0;

/// Arguments for the `init` subcommand.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Sealedit config directory (defaults to the OS config dir / `sealedit`).
    pub dir: Option<PathBuf>,
}

/// Resolve the default sealedit config directory for the current user.
pub fn default_config_dir() -> Result<PathBuf> {
    dirs::config_dir()
        .map(|dir| dir.join(DEFAULT_DIR_NAME))
        .ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "cannot determine the system config directory",
            ))
        })
}

/// Run `init` with the interactive no-echo terminal password prompt.
pub fn run(args: InitArgs, capabilities: &PlatformCapabilities) -> Result<()> {
    let default_editor = default_editor_for_config()?;
    init_with_prompt_and_editor(
        args.dir.as_deref(),
        capabilities,
        default_editor,
        |prompt| rpassword::prompt_password(prompt).map_err(Error::Io),
    )
}

/// Choose the initial `default_editor` from the environment, falling back to
/// `vim` only when no editor variable is set. A set-but-rejected editor fails
/// rather than being silently replaced.
fn default_editor_for_config() -> Result<Option<String>> {
    match EditorSpec::from_env() {
        Ok(spec) => default_editor_from_spec(spec).map(Some),
        Err(EditorError::EmptySpec) => Ok(Some("vim".to_owned())),
        Err(err) => Err(map_editor_error(err)),
    }
}

/// Validate an editor spec against the editor rule table and serialize it as
/// a whitespace-separated command for `config.json`.
fn default_editor_from_spec(spec: EditorSpec) -> Result<String> {
    sealedit_editor::rules::validate_spec(&spec).map_err(map_editor_error)?;
    let mut command = spec.program.to_string_lossy().into_owned();
    for arg in &spec.args {
        command.push(' ');
        command.push_str(&arg.to_string_lossy());
    }
    Ok(command)
}

/// Run `init` with an injectable password prompt and the `vim` default editor.
pub fn init_with_prompt<P>(
    dir: Option<&Path>,
    capabilities: &PlatformCapabilities,
    prompt: P,
) -> Result<()>
where
    P: FnMut(&str) -> Result<String>,
{
    init_with_prompt_and_editor(dir, capabilities, Some("vim".to_owned()), prompt)
}

/// Run `init` with an injectable password prompt and a caller-supplied default
/// editor for `config.json`.
///
/// Production supplies `rpassword::prompt_password` for no-echo terminal
/// input; tests supply a deterministic prompt reader.
pub fn init_with_prompt_and_editor<P>(
    dir: Option<&Path>,
    capabilities: &PlatformCapabilities,
    default_editor: Option<String>,
    mut prompt: P,
) -> Result<()>
where
    P: FnMut(&str) -> Result<String>,
{
    let config_dir = match dir {
        Some(path) => path.to_path_buf(),
        None => default_config_dir()?,
    };

    create_config_dir(&config_dir)?;

    let initialised = (|| -> Result<()> {
        let password = read_password(&mut prompt)?;
        password.with_password(|text| capabilities.memory_locker().lock(text.as_bytes()))?;

        let mut root_key_bytes = [0u8; ARGON2_KEY_LEN];
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        let mut default_seed = [0u8; SEED_LEN];
        rand::fill(&mut root_key_bytes);
        rand::fill(&mut salt);
        rand::fill(&mut nonce);
        rand::fill(&mut default_seed);
        let root_key = SecretBytes::new(root_key_bytes);
        capabilities.memory_locker().lock(root_key.as_bytes())?;

        let aad = Argon2SlotAad {
            header: SlotHeader::new(INITIAL_REVISION, ARGON2_SLOT_TYPE, INITIAL_SLOT_INDEX, 1),
            nonce,
            salt,
            params: Argon2Params::default(),
        };
        let credential = password.with_password(|text| {
            let mut buf = SecretBuf::with_capacity(text.len());
            buf.append(text.as_bytes())
                .expect("password fits reserved capacity");
            buf
        });
        capabilities.memory_locker().unlock(root_key.as_bytes())?;
        let slot = Argon2Slot::new(credential, root_key, aad)?;
        let keystore = Keystore::new(
            KeystoreHeader::new(1, INITIAL_REVISION),
            vec![RegistrySlot::Argon2(slot)],
        )?;

        let keystore_path = config_dir.join(KEYSTORE_FILE_NAME);
        write_private_file(&keystore_path, &keystore.to_bytes())?;
        let config = Config::new(
            keystore_path,
            default_seed,
            keystore.header().revision(),
            INITIAL_SLOT_INDEX,
            default_slot_descriptions(&keystore),
        )
        .with_default_editor(default_editor);
        let config_path = config_dir.join(CONFIG_FILE_NAME);
        write_private_file(&config_path, config.encode()?.as_bytes())?;

        password.with_password(|text| capabilities.memory_locker().unlock(text.as_bytes()))?;
        Ok(())
    })();

    if let Err(err) = initialised {
        let _ = fs::remove_file(config_dir.join(CONFIG_FILE_NAME));
        let _ = fs::remove_file(config_dir.join(KEYSTORE_FILE_NAME));
        let _ = fs::remove_dir(&config_dir);
        return Err(err);
    }

    eprintln!("Initialized sealedit config in {}", config_dir.display());
    Ok(())
}

/// Prompt twice and return the confirmed password as a [`SecretStr`].
fn read_password<P>(prompt: &mut P) -> Result<SecretStr>
where
    P: FnMut(&str) -> Result<String>,
{
    let mut first = prompt("Enter password for new keystore: ")?;
    let mut confirm = prompt("Confirm password: ")?;
    if first.is_empty() {
        first.zeroize();
        confirm.zeroize();
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty password is not allowed",
        )));
    }
    let matches = first == confirm;
    confirm.zeroize();
    if !matches {
        first.zeroize();
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passwords do not match",
        )));
    }
    Ok(SecretStr::new(first))
}

/// Create `path` exclusively, rejecting any pre-existing directory or file.
#[cfg(unix)]
fn create_config_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|err| map_create_dir_error(err, path))
}

/// Create `path` exclusively, rejecting any pre-existing directory or file.
#[cfg(not(unix))]
fn create_config_dir(path: &Path) -> Result<()> {
    DirBuilder::new()
        .create(path)
        .map_err(|err| map_create_dir_error(err, path))
}

fn map_create_dir_error(err: io::Error, path: &Path) -> Error {
    if err.kind() == io::ErrorKind::AlreadyExists {
        Error::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "sealedit config directory already exists: {}",
                path.display()
            ),
        ))
    } else {
        Error::Io(err)
    }
}

/// Write `bytes` to a newly created private file, never overwriting an existing
/// file and removing it if writing or syncing fails.
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let written = (|| -> Result<()> {
        let mut file = options.open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = written {
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealedit_core::seed::{SeedParent, SeedTree};
    use sealedit_core::slot::{ARGON2_SLOT_TYPE, Argon2Params, Slot};

    fn fixed_prompt(password: &str) -> impl FnMut(&str) -> Result<String> + '_ {
        move |_| Ok(password.to_owned())
    }

    #[test]
    fn init_creates_valid_keystore_and_config() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config_dir = dir.path().join("sealedit");
        let capabilities = PlatformCapabilities::system();

        init_with_prompt(
            Some(&config_dir),
            &capabilities,
            fixed_prompt("correct horse"),
        )
        .expect("init succeeds");

        let keystore_bytes = fs::read(config_dir.join(KEYSTORE_FILE_NAME)).expect("read keystore");
        let keystore = Keystore::from_bytes(&keystore_bytes).expect("parse keystore");
        assert_eq!(keystore.header().slot_count(), 1);
        assert_eq!(keystore.header().revision(), INITIAL_REVISION);
        let RegistrySlot::Argon2(slot) = &keystore.slots()[0];
        let argon2 = slot.aad();
        assert_eq!(argon2.params, Argon2Params::default());
        assert_eq!(argon2.header.slot_type(), ARGON2_SLOT_TYPE);
        assert_eq!(argon2.header.revision(), INITIAL_REVISION);
        assert_eq!(argon2.header.slot_index(), 0);
        assert_eq!(argon2.header.slot_count(), 1);

        let mut credential = SecretBuf::with_capacity("correct horse".len());
        credential
            .append(b"correct horse")
            .expect("credential fits capacity");
        slot.unwrap(credential)
            .expect("unwrap root key with password");

        let config = Config::load(&config_dir.join(CONFIG_FILE_NAME)).expect("load config");
        assert_eq!(config.revision, keystore.header().revision());
        assert_eq!(config.default_slot, INITIAL_SLOT_INDEX);
        assert_eq!(config.slots.len(), 1);
        assert_eq!(config.slots[0].slot_index, 0);
        assert_eq!(config.slots[0].slot_type, ARGON2_SLOT_TYPE);
        assert_eq!(
            config.slots[0].description,
            crate::config::default_slot_description(ARGON2_SLOT_TYPE).expect("default description")
        );
        config
            .validate_against_keystore(&keystore)
            .expect("init config matches keystore");
        assert_eq!(config.keystore, config_dir.join(KEYSTORE_FILE_NAME));
        assert_eq!(config.default_editor.as_deref(), Some("vim"));
        assert_eq!(config.seed_paths.len(), 1);
        assert_eq!(config.seed_paths[0].seed, config.default_seed);
        assert!(config.seed_paths[0].parent.is_none());
        let seed = config.default_seed().expect("decode default seed");
        assert_eq!(
            config.seed_tree().expect("seed tree").parent_of(&seed),
            SeedParent::Root
        );
    }

    #[test]
    fn default_editor_from_spec_rejects_disallowed_editors_and_preserves_args() {
        let rejected = EditorSpec::parse("code").expect("parse GUI spec");
        assert!(default_editor_from_spec(rejected).is_err());

        let shell = EditorSpec::parse("sh").expect("parse shell spec");
        assert!(default_editor_from_spec(shell).is_err());

        let vim = EditorSpec::parse("vim -u NONE").expect("parse vim spec");
        assert_eq!(
            default_editor_from_spec(vim).expect("allowed editor serializes"),
            "vim -u NONE"
        );
    }

    #[test]
    fn init_persists_default_editor_in_config() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config_dir = dir.path().join("sealedit");

        init_with_prompt_and_editor(
            Some(&config_dir),
            &PlatformCapabilities::system(),
            Some("nano".into()),
            fixed_prompt("correct horse"),
        )
        .expect("init succeeds");

        let config = Config::load(&config_dir.join(CONFIG_FILE_NAME)).expect("load config");
        assert_eq!(config.default_editor.as_deref(), Some("nano"));
    }

    #[test]
    fn init_refuses_existing_config_dir_without_touching_it() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config_dir = dir.path().join("sealedit");
        fs::create_dir(&config_dir).expect("pre-existing dir");
        let sentinel = config_dir.join("keep.txt");
        fs::write(&sentinel, b"untouched").expect("write sentinel");

        let err = init_with_prompt(Some(&config_dir), &PlatformCapabilities::system(), |_| {
            panic!("password prompt must not run when config dir exists")
        })
        .expect_err("existing dir must abort");
        assert!(err.to_string().contains(&format!(
            "sealedit config directory already exists: {}",
            config_dir.display()
        )));
        assert_eq!(fs::read(&sentinel).expect("sentinel"), b"untouched");
        assert!(!config_dir.join(KEYSTORE_FILE_NAME).exists());
        assert!(!config_dir.join(CONFIG_FILE_NAME).exists());
    }

    #[test]
    fn mismatched_or_empty_password_aborts_and_cleans_up() {
        for (first, second) in [("alpha", "beta"), ("", "")] {
            let dir = tempfile::tempdir().expect("temp dir");
            let config_dir = dir.path().join("sealedit");
            let mut answers = [first.to_owned(), second.to_owned()].into_iter();
            let err = init_with_prompt(Some(&config_dir), &PlatformCapabilities::system(), |_| {
                Ok(answers.next().expect("two prompts"))
            })
            .expect_err("invalid password must abort");
            assert!(matches!(err, Error::Io(_)));
            assert!(!config_dir.exists(), "partial config dir must be removed");
        }
    }
}
