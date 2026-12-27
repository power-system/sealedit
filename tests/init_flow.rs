//! Integration tests for the `init` subcommand, config directory defaults,
//! keystore Argon2 slot and generated seed tree.

use std::fs;
use std::path::Path;
use std::process::Command;

use sealedit::config::{CONFIG_FILE_NAME, Config, KEYSTORE_FILE_NAME};
use sealedit::init::init_with_prompt;
use sealedit_core::content::ContentAead;
use sealedit_core::error::Error;
use sealedit_core::hkdf::{derive_node_key, walk_tree};
use sealedit_core::secret::{SecretBuf, SecretBytes};
use sealedit_core::seed::{SeedParent, SeedTree};
use sealedit_core::slot::{RegistrySlot, Slot};
use sealedit_platform::PlatformCapabilities;
use tempfile::TempDir;

const PASSWORD: &str = "correct horse battery staple";

fn prompt_with(password: &str) -> impl FnMut(&str) -> Result<String, Error> + '_ {
    move |_| Ok(password.to_owned())
}

fn secret_buf(text: &str) -> SecretBuf {
    let mut buf = SecretBuf::with_capacity(text.len());
    buf.append(text.as_bytes()).expect("password fits capacity");
    buf
}

fn init_dir(dir: &Path) {
    init_with_prompt(
        Some(dir),
        &PlatformCapabilities::system(),
        prompt_with(PASSWORD),
    )
    .expect("init succeeds");
}

#[test]
fn cli_init_refuses_existing_default_config_dir() {
    let home = tempfile::tempdir().expect("temp dir");
    let default_dir = home.path().join("sealedit");
    fs::create_dir(&default_dir).expect("create default config dir");
    let sentinel = default_dir.join("keep.txt");
    fs::write(&sentinel, b"untouched").expect("write sentinel");

    let output = Command::new(env!("CARGO_BIN_EXE_sealedit"))
        .arg("init")
        .env("XDG_CONFIG_HOME", home.path())
        .output()
        .expect("run sealedit init");

    assert!(!output.status.success(), "existing default dir must abort");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("sealedit config directory already exists"),
        "unexpected message: {stderr}"
    );
    assert!(stderr.contains(&default_dir.display().to_string()));
    assert_eq!(fs::read(&sentinel).expect("sentinel"), b"untouched");
    assert!(!default_dir.join(KEYSTORE_FILE_NAME).exists());
    assert!(!default_dir.join(CONFIG_FILE_NAME).exists());
}

#[test]
fn cli_init_refuses_existing_explicit_dir() {
    let dir = tempfile::tempdir().expect("temp dir");
    let output = Command::new(env!("CARGO_BIN_EXE_sealedit"))
        .arg("init")
        .arg(dir.path())
        .output()
        .expect("run sealedit init with explicit dir");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&format!(
        "sealedit config directory already exists: {}",
        dir.path().display()
    )));
}

#[cfg(unix)]
#[test]
fn init_creates_private_dir_and_files() {
    use std::os::unix::fs::PermissionsExt;

    let parent = tempfile::tempdir().expect("temp dir");
    let config_dir = parent.path().join("sealedit");
    init_dir(&config_dir);

    let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode(&config_dir), 0o700);
    assert_eq!(mode(&config_dir.join(KEYSTORE_FILE_NAME)), 0o600);
    assert_eq!(mode(&config_dir.join(CONFIG_FILE_NAME)), 0o600);
}

#[test]
fn generated_config_and_keystore_support_tree_derivation() {
    let parent: TempDir = tempfile::tempdir().expect("temp dir");
    let config_dir = parent.path().join("sealedit");
    init_dir(&config_dir);

    let config = Config::load(&config_dir.join(CONFIG_FILE_NAME)).expect("load config");
    assert!(config.keystore.is_absolute());
    assert_eq!(config.keystore, config_dir.join(KEYSTORE_FILE_NAME));
    assert_eq!(config.seed_paths.len(), 1);
    assert_eq!(config.seed_paths[0].parent, None);

    let store = sealedit_core::keystore::Keystore::from_bytes(
        &fs::read(&config.keystore).expect("read keystore"),
    )
    .expect("parse keystore");
    assert_eq!(store.slots().len(), 1);
    let RegistrySlot::Argon2(slot) = &store.slots()[0];

    let wrong = slot.unwrap(secret_buf("wrong password"));
    assert!(matches!(wrong, Err(Error::AuthFailed)));

    let wrapped = slot.unwrap(secret_buf(PASSWORD)).expect("unwrap root key");
    let root_bytes: [u8; 32] = wrapped
        .as_slice()
        .try_into()
        .expect("unwrapped root key is 32 bytes");
    let root_key = SecretBytes::new(root_bytes);

    let default_seed = config.default_seed().expect("decode default seed");
    let tree = config.seed_tree().expect("seed tree");
    assert_eq!(tree.parent_of(&default_seed), SeedParent::Root);

    let parent_key = walk_tree(&root_key, &tree, &default_seed).expect("walk default seed");
    let leaf_seed = [0x77u8; 16];
    let content_key = derive_node_key(&parent_key, &leaf_seed);
    let aead = sealedit_core::content::aead_from_id(0x01).expect("content aead");
    let nonce = aead.random_nonce();
    let header_aad = vec![0u8; 73];
    let ciphertext = aead
        .encrypt(&content_key, &nonce, &header_aad, b"secret content")
        .expect("encrypt with generated hierarchy");
    let plaintext = aead
        .decrypt(&content_key, &nonce, &header_aad, &ciphertext)
        .expect("decrypt with generated hierarchy");
    assert_eq!(plaintext.as_slice(), b"secret content");
}
