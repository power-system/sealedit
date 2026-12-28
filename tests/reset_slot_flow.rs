//! Integration tests for the `reset-slot` subcommand.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use sealedit::config::{CONFIG_FILE_NAME, Config, KEYSTORE_FILE_NAME, default_slot_descriptions};
use sealedit::init::init_with_prompt;
use sealedit::reset_slot::run_with_config_and_prompts;
use sealedit_core::error::{Error, Result};
use sealedit_core::keystore::{Keystore, KeystoreHeader};
use sealedit_core::secret::{SecretBuf, SecretBytes};
use sealedit_core::slot::{
    ARGON2_KEY_LEN, ARGON2_SLOT_TYPE, Argon2Params, Argon2Slot, Argon2SlotAad, RegistrySlot, Slot,
    SlotHeader,
};
use sealedit_platform::PlatformCapabilities;
use tempfile::TempDir;

const OLD_PASSWORD: &str = "old correct horse";
const NEW_PASSWORD: &str = "new battery staple";
const REVISION: u64 = 7;

fn credential(password: &str) -> SecretBuf {
    let mut buf = SecretBuf::with_capacity(password.len());
    buf.append(password.as_bytes())
        .expect("password fits reserved capacity");
    buf
}

fn test_params() -> Argon2Params {
    Argon2Params {
        m_cost: 64,
        t_cost: 2,
        p_cost: 2,
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).expect("create private file");
    file.write_all(bytes).expect("write private file");
    file.sync_all().expect("sync private file");
}

fn slot_for(
    revision: u64,
    index: u8,
    count: u8,
    password: &str,
    root_key: &SecretBytes<ARGON2_KEY_LEN>,
) -> RegistrySlot {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rand::fill(&mut salt);
    rand::fill(&mut nonce);
    let aad = Argon2SlotAad {
        header: SlotHeader::new(revision, ARGON2_SLOT_TYPE, index, count),
        nonce,
        salt,
        params: test_params(),
    };
    RegistrySlot::Argon2(
        Argon2Slot::new(
            credential(password),
            SecretBytes::new(*root_key.as_bytes()),
            aad,
        )
        .expect("wrap root key"),
    )
}

/// Build a config directory with several Argon2 slots wrapping the same root key.
fn multi_slot_fixture(
    passwords: &[&str],
    root_key: &SecretBytes<ARGON2_KEY_LEN>,
) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let config_dir = dir.path().join("sealedit");
    fs::create_dir(&config_dir).expect("create config dir");

    let count = u8::try_from(passwords.len()).expect("slot count fits u8");
    let slots = passwords
        .iter()
        .enumerate()
        .map(|(index, password)| {
            slot_for(
                REVISION,
                u8::try_from(index).expect("slot index fits u8"),
                count,
                password,
                root_key,
            )
        })
        .collect();
    let keystore = Keystore::new(KeystoreHeader::new(count, REVISION), slots)
        .expect("build multi-slot keystore");
    let keystore_path = config_dir.join(KEYSTORE_FILE_NAME);
    write_private(&keystore_path, &keystore.to_bytes());

    let config = Config::new(
        keystore_path.clone(),
        [0x11u8; 16],
        REVISION,
        0,
        default_slot_descriptions(&keystore),
    );
    let config_path = config_dir.join(CONFIG_FILE_NAME);
    write_private(
        &config_path,
        config.encode().expect("encode config").as_bytes(),
    );

    (dir, config_path)
}

fn prompt_answers<'a>(answers: &'a [&str]) -> impl FnMut(&str) -> Result<String> + 'a {
    let mut answers = answers.iter();
    move |_| Ok((*answers.next().expect("prompt answer")).to_owned())
}

fn select_index(index: u8) -> impl FnMut(&[sealedit::config::SlotDescriptionEntry]) -> Result<u8> {
    move |_| Ok(index)
}

fn unwrap_with(keystore: &Keystore, index: usize, password: &str) -> SecretBytes<ARGON2_KEY_LEN> {
    let slot = &keystore.slots()[index];
    let unwrapped = slot.unwrap(credential(password)).expect("unwrap root key");
    let bytes: [u8; ARGON2_KEY_LEN] = unwrapped
        .as_slice()
        .try_into()
        .expect("root key is 32 bytes");
    SecretBytes::new(bytes)
}

fn load_keystore(path: &Path) -> Keystore {
    Keystore::from_bytes(&fs::read(path).expect("read keystore")).expect("parse keystore")
}

#[test]
fn reset_slot_changes_password_and_preserves_root_key_and_config() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config_dir = dir.path().join("sealedit");
    init_with_prompt(
        Some(&config_dir),
        &PlatformCapabilities::system(),
        prompt_answers(&[OLD_PASSWORD, OLD_PASSWORD]),
    )
    .expect("init succeeds");

    let config_path = config_dir.join(CONFIG_FILE_NAME);
    let keystore_path = config_dir.join(KEYSTORE_FILE_NAME);
    let before_bytes = fs::read(&keystore_path).expect("read old keystore");
    let before = Keystore::from_bytes(&before_bytes).expect("parse old keystore");
    let before_salt = match &before.slots()[0] {
        RegistrySlot::Argon2(slot) => slot.aad().salt,
    };
    let before_nonce = match &before.slots()[0] {
        RegistrySlot::Argon2(slot) => slot.aad().nonce,
    };
    let root_key = unwrap_with(&before, 0, OLD_PASSWORD);
    let config_before = fs::read(&config_path).expect("read config");

    run_with_config_and_prompts(
        &config_path,
        &PlatformCapabilities::system(),
        select_index(0),
        prompt_answers(&[OLD_PASSWORD, NEW_PASSWORD, NEW_PASSWORD]),
    )
    .expect("reset succeeds");

    let after_bytes = fs::read(&keystore_path).expect("read new keystore");
    let after = Keystore::from_bytes(&after_bytes).expect("parse new keystore");
    assert_eq!(
        after.header(),
        before.header(),
        "header and revision unchanged"
    );
    assert_eq!(&after_bytes[..17], &before_bytes[..17]);
    assert_eq!(after.slots().len(), 1);
    assert_eq!(
        after.slots()[0].header().to_bytes(),
        before.slots()[0].header().to_bytes()
    );
    assert!(matches!(
        after.slots()[0].unwrap(credential(OLD_PASSWORD)),
        Err(Error::AuthFailed)
    ));
    assert_eq!(
        unwrap_with(&after, 0, NEW_PASSWORD).as_bytes(),
        root_key.as_bytes()
    );
    let RegistrySlot::Argon2(new_slot) = &after.slots()[0];
    assert_ne!(new_slot.aad().salt, before_salt);
    assert_ne!(new_slot.aad().nonce, before_nonce);
    assert_eq!(new_slot.aad().params, Argon2Params::default());

    let config = Config::load(&config_path).expect("load config");
    config
        .validate_against_keystore(&after)
        .expect("config still matches keystore");
    assert_eq!(fs::read(&config_path).expect("read config"), config_before);

    let entries: Vec<_> = fs::read_dir(&config_dir)
        .expect("read config dir")
        .map(|entry| entry.expect("dir entry").file_name())
        .collect();
    assert_eq!(
        entries.len(),
        2,
        "no leftover temp or lock files: {entries:?}"
    );
}

#[test]
fn reset_slot_selects_second_slot_and_leaves_first_intact() {
    let root_key = SecretBytes::<ARGON2_KEY_LEN>::new([0x2a; ARGON2_KEY_LEN]);
    let (_dir, config_path) = multi_slot_fixture(&["old-zero", "old-one"], &root_key);
    let keystore_path = config_path
        .parent()
        .expect("config dir")
        .join(KEYSTORE_FILE_NAME);
    let before = load_keystore(&keystore_path);

    let seen = std::cell::RefCell::new(Vec::new());
    run_with_config_and_prompts(
        &config_path,
        &PlatformCapabilities::system(),
        |slots| {
            *seen.borrow_mut() = slots.to_vec();
            Ok(1)
        },
        prompt_answers(&["old-one", "new-one", "new-one"]),
    )
    .expect("reset second slot succeeds");

    let descriptions = seen.borrow();
    assert_eq!(descriptions.len(), 2);
    assert_eq!(descriptions[0].slot_index, 0);
    assert_eq!(descriptions[1].slot_index, 1);
    assert!(!descriptions[0].description.trim().is_empty());

    let after = load_keystore(&keystore_path);
    assert_eq!(after.header(), before.header());
    assert_eq!(
        after.slots()[0].to_bytes(),
        before.slots()[0].to_bytes(),
        "slot 0 must be byte-identical"
    );
    assert_eq!(
        after.slots()[1].header().to_bytes(),
        before.slots()[1].header().to_bytes()
    );
    assert_eq!(
        unwrap_with(&after, 0, "old-zero").as_bytes(),
        root_key.as_bytes()
    );
    assert_eq!(
        unwrap_with(&after, 1, "new-one").as_bytes(),
        root_key.as_bytes()
    );
    assert!(matches!(
        after.slots()[1].unwrap(credential("old-one")),
        Err(Error::AuthFailed)
    ));
    Config::load(&config_path)
        .expect("load config")
        .validate_against_keystore(&after)
        .expect("config matches keystore");
}

#[test]
fn failed_resets_leave_keystore_byte_identical() {
    let root_key = SecretBytes::<ARGON2_KEY_LEN>::new([0x2a; ARGON2_KEY_LEN]);
    let (_dir, config_path) = multi_slot_fixture(&[OLD_PASSWORD], &root_key);
    let keystore_path = config_path
        .parent()
        .expect("config dir")
        .join(KEYSTORE_FILE_NAME);
    let before = fs::read(&keystore_path).expect("read keystore");

    let cases: &[(&[&str], &str)] = &[
        (
            &["wrong password", NEW_PASSWORD, NEW_PASSWORD],
            "authentication",
        ),
        (
            &[OLD_PASSWORD, NEW_PASSWORD, "mismatch"],
            "passwords do not match",
        ),
        (&[OLD_PASSWORD, "", ""], "empty password is not allowed"),
    ];
    for (answers, message) in cases {
        let err = run_with_config_and_prompts(
            &config_path,
            &PlatformCapabilities::system(),
            select_index(0),
            prompt_answers(answers),
        )
        .expect_err("failed reset must return an error");
        assert!(err.to_string().contains(message), "unexpected error: {err}");
        assert_eq!(
            fs::read(&keystore_path).expect("read keystore"),
            before,
            "keystore must remain unchanged after {message}"
        );
    }
    assert!(!keystore_path.with_extension("bin.lock").exists());
}

#[test]
fn out_of_range_slot_index_is_rejected_without_prompting() {
    let root_key = SecretBytes::<ARGON2_KEY_LEN>::new([0x2a; ARGON2_KEY_LEN]);
    let (_dir, config_path) = multi_slot_fixture(&[OLD_PASSWORD], &root_key);
    let keystore_path = config_path
        .parent()
        .expect("config dir")
        .join(KEYSTORE_FILE_NAME);
    let before = fs::read(&keystore_path).expect("read keystore");

    let err = run_with_config_and_prompts(
        &config_path,
        &PlatformCapabilities::system(),
        select_index(9),
        |_| panic!("password prompt must not run for an out-of-range slot"),
    )
    .expect_err("out-of-range index rejected");
    assert!(err.to_string().contains("slot index 9 is out of range"));
    assert_eq!(fs::read(&keystore_path).expect("read keystore"), before);
}

#[cfg(unix)]
#[test]
fn replaced_keystore_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let root_key = SecretBytes::<ARGON2_KEY_LEN>::new([0x2a; ARGON2_KEY_LEN]);
    let (_dir, config_path) = multi_slot_fixture(&[OLD_PASSWORD], &root_key);
    let keystore_path = config_path
        .parent()
        .expect("config dir")
        .join(KEYSTORE_FILE_NAME);

    run_with_config_and_prompts(
        &config_path,
        &PlatformCapabilities::system(),
        select_index(0),
        prompt_answers(&[OLD_PASSWORD, NEW_PASSWORD, NEW_PASSWORD]),
    )
    .expect("reset succeeds");

    let mode = fs::metadata(&keystore_path)
        .expect("keystore metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn cli_help_lists_reset_slot() {
    let output = Command::new(env!("CARGO_BIN_EXE_sealedit"))
        .arg("--help")
        .output()
        .expect("run sealedit --help");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("reset-slot"));
}
