//! End-to-end tests for the `edit` flow and CLI dispatcher.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio, id};
use std::time::Duration;

use sealedit::config::{CONFIG_FILE_NAME, Config, KEYSTORE_FILE_NAME, default_slot_descriptions};
use sealedit::edit::{EditArgs, edit_with_config, run_with_config_and_prompt};
use sealedit_core::content::{ContentAead, aead_from_id, nonce_len};
use sealedit_core::error::{Error, Result};
use sealedit_core::header::{FileHeader, HEADER_PREFIX_LEN};
use sealedit_core::hkdf::{derive_node_key, walk_tree};
use sealedit_core::keystore::{Keystore, KeystoreHeader};
use sealedit_core::secret::{SecretBuf, SecretBytes, SecretStr};
use sealedit_core::seed::ConfigSeedTree;
use sealedit_core::slot::{
    ARGON2_SLOT_TYPE, Argon2Params, Argon2Slot, Argon2SlotAad, RegistrySlot, Slot, SlotHeader,
};
use sealedit_editor::EditorSpec;
use sealedit_platform::PlatformCapabilities;
use tempfile::TempDir;

const PASSWORD: &str = "correct horse battery staple";
const ORIGINAL: &[u8] = b"original secret\n";
const EDITED: &[u8] = b"edited secret\n";
const VIM_CLEAR: &str = "vim -u NONE -es -c %d -c wq";
const LOW_COST: Argon2Params = Argon2Params {
    m_cost: 64,
    t_cost: 1,
    p_cost: 1,
};

fn secret_buf(text: &str) -> SecretBuf {
    let mut buf = SecretBuf::with_capacity(text.len());
    buf.append(text.as_bytes()).expect("password fits capacity");
    buf
}

fn content_key(
    root_key: &SecretBytes<32>,
    parent_seed: &[u8; 16],
    leaf_seed: &[u8; 16],
) -> SecretBytes<32> {
    let mut tree = ConfigSeedTree::new();
    tree.insert(*parent_seed, None);
    let parent_key = walk_tree(root_key, &tree, parent_seed).expect("derive parent key");
    derive_node_key(&parent_key, leaf_seed)
}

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

fn lock_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

struct Fixture {
    dir: TempDir,
    xdg_config_home: PathBuf,
    config_path: PathBuf,
    config: Config,
    file: PathBuf,
    root_key: [u8; 32],
    parent_seed: [u8; 16],
    leaf_seed: [u8; 16],
}

impl Fixture {
    fn new(plaintext: &[u8], generation: u64) -> Self {
        Self::with_file_parent_seed(plaintext, generation, [0x11u8; 16])
    }

    fn with_file_parent_seed(plaintext: &[u8], generation: u64, parent_seed: [u8; 16]) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let xdg_config_home = dir.path().join("xdg");
        let config_dir = xdg_config_home.join("sealedit");
        fs::create_dir_all(&config_dir).expect("create config dir");
        let file = dir.path().join("secret.sedit.sealed");
        let keystore = config_dir.join(KEYSTORE_FILE_NAME);
        let root_key_bytes = [0x22u8; 32];
        let root_key = SecretBytes::new(root_key_bytes);
        let config_parent_seed = [0x11u8; 16];
        let leaf_seed = [0x33u8; 16];

        let aad = Argon2SlotAad {
            header: SlotHeader::new(1, ARGON2_SLOT_TYPE, 0, 1),
            nonce: [0x55u8; 24],
            salt: [0x44u8; 16],
            params: LOW_COST,
        };
        let slot = Argon2Slot::new(secret_buf(PASSWORD), SecretBytes::new(root_key_bytes), aad)
            .expect("create slot");
        let store = Keystore::new(KeystoreHeader::new(1, 1), vec![RegistrySlot::Argon2(slot)])
            .expect("build keystore");
        fs::write(&keystore, store.to_bytes()).expect("write keystore");

        let config = Config::new(
            keystore,
            config_parent_seed,
            store.header().revision(),
            0,
            default_slot_descriptions(&store),
        )
        .with_default_editor(Some(VIM_CLEAR.to_owned()));
        let config_path = config_dir.join(CONFIG_FILE_NAME);
        fs::write(&config_path, config.encode().expect("encode config")).expect("write config");

        let key = content_key(&root_key, &parent_seed, &leaf_seed);
        let aead = aead_from_id(0x01).expect("content aead");
        let nonce = aead.random_nonce();
        let header = FileHeader::new(0x01, generation, parent_seed, leaf_seed, nonce.clone())
            .expect("header");
        let mut bytes = header.to_bytes();
        let body = aead
            .encrypt(&key, &nonce, &bytes, plaintext)
            .expect("encrypt content");
        bytes.extend_from_slice(&body);
        fs::write(&file, bytes).expect("write encrypted file");

        Self {
            dir,
            xdg_config_home,
            config_path,
            config,
            file,
            root_key: root_key_bytes,
            parent_seed: config_parent_seed,
            leaf_seed,
        }
    }

    fn with_default_editor(mut self, editor: Option<&str>) -> Self {
        self.config = self
            .config
            .clone()
            .with_default_editor(editor.map(str::to_owned));
        fs::write(
            &self.config_path,
            self.config.encode().expect("encode config"),
        )
        .expect("write config");
        self
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(&self.file).expect("read encrypted file")
    }

    fn decrypt(&self, password: &SecretStr, bytes: &[u8]) -> Result<(SecretBuf, FileHeader)> {
        let (header, aad, body) = split_file(bytes).expect("parse header and body");
        let store_bytes = fs::read(&self.config.keystore).expect("read keystore");
        let store = Keystore::from_bytes(&store_bytes).expect("parse keystore");
        let root = store.slots()[0]
            .unwrap(secret_buf(&password.with_password(str::to_owned)))
            .expect("unwrap root key");
        let root_bytes: [u8; 32] = root
            .as_slice()
            .try_into()
            .expect("unwrapped root key is 32 bytes");
        assert_eq!(root_bytes, self.root_key);
        let root_key = SecretBytes::new(root_bytes);
        let key = content_key(&root_key, header.parent_seed(), header.leaf_seed());
        let aead = aead_from_id(header.aead_id())?;
        let plaintext = aead.decrypt(&key, header.content_nonce(), aad, body)?;
        Ok((plaintext, header))
    }
}

fn password(text: &str) -> SecretStr {
    SecretStr::new(text.to_owned())
}

fn editor_spec() -> EditorSpec {
    EditorSpec::new("nano").with_timeout(Duration::from_secs(5))
}

fn overwrite_carrier(carrier_path: &Path, content: &[u8]) -> Result<()> {
    let mut editor = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(carrier_path)?;
    editor.write_all(content)?;
    Ok(())
}

fn cli_edit_output(fixture: &Fixture, extra_args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sealedit"))
        .arg("edit")
        .arg(&fixture.file)
        .args(extra_args)
        .env("XDG_CONFIG_HOME", &fixture.xdg_config_home)
        .output()
        .expect("run sealedit edit")
}

fn script_available() -> bool {
    Command::new("script").arg("--version").output().is_ok()
}

fn vim_available() -> bool {
    Command::new("vim").arg("--version").output().is_ok()
}

/// Run the real CLI binary inside a pseudo-terminal so `rpassword` can prompt
/// on `/dev/tty`; the piped password is delivered through the PTY, never read
/// directly from the process's stdin.
fn spawn_pty_cli_edit(fixture: &Fixture, extra_args: &[&str]) -> Child {
    let mut argv = vec![
        shell_quote(env!("CARGO_BIN_EXE_sealedit")),
        "edit".to_owned(),
        shell_quote(&fixture.file.display().to_string()),
    ];
    for arg in extra_args {
        argv.push(shell_quote(arg));
    }
    Command::new("script")
        .arg("-qefO")
        .arg(fixture.dir.path().join("script.log"))
        .arg("--")
        .args(argv)
        .env("XDG_CONFIG_HOME", &fixture.xdg_config_home)
        .env_remove("SEALEDIT_EDITOR")
        .env_remove("VISUAL")
        .env("EDITOR", VIM_CLEAR)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn sealedit edit under pty")
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

#[test]
fn edit_flow_round_trips_plaintext_with_fresh_nonce_and_incremented_generation() {
    let fixture = Fixture::new(ORIGINAL, 7);
    let original_bytes = fixture.bytes();
    let (original_header, _, _) = split_file(&original_bytes).expect("original header");
    let capabilities = PlatformCapabilities::system();
    let mut saw_link_target = String::new();

    edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &capabilities,
        |session, carrier_path| {
            saw_link_target = fs::read_link(carrier_path)
                .expect("carrier link")
                .to_string_lossy()
                .into_owned();
            let seen = fs::read(carrier_path).expect("editor reads carrier");
            assert_eq!(seen, ORIGINAL, "carrier must contain decrypted plaintext");
            assert_eq!(
                carrier_path.file_name().and_then(|name| name.to_str()),
                Some("secret.sedit")
            );
            assert_eq!(session.tmpdir().path().join("secret.sedit"), carrier_path);
            overwrite_carrier(carrier_path, EDITED)
        },
    )
    .expect("edit flow succeeds");

    assert!(
        saw_link_target.starts_with(&format!("/proc/{}/fd/", id())),
        "carrier link must target this process fd, got {saw_link_target}"
    );
    let updated = fixture.bytes();
    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &updated)
        .expect("decrypt re-encrypted file");
    assert_eq!(plaintext.as_slice(), EDITED);
    assert_eq!(header.generation(), 8);
    assert_eq!(header.aead_id(), 0x01);
    assert_eq!(header.parent_seed(), &fixture.parent_seed);
    assert_eq!(header.leaf_seed(), &fixture.leaf_seed);
    assert_ne!(header.content_nonce(), original_header.content_nonce());
    assert_ne!(updated, original_bytes);
    assert_eq!(updated.len(), header.header_len() + EDITED.len() + 16);

    // Tampering with any header byte or the last tag byte must fail authentication.
    let mut tampered = updated.clone();
    tampered[9] ^= 0x01;
    assert!(matches!(
        fixture.decrypt(&password(PASSWORD), &tampered),
        Err(Error::AuthFailed)
    ));
    let mut tampered = updated;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(matches!(
        fixture.decrypt(&password(PASSWORD), &tampered),
        Err(Error::AuthFailed)
    ));
}

#[test]
fn wrong_password_reports_auth_failed_and_leaves_file_unchanged() {
    let fixture = Fixture::new(ORIGINAL, 1);
    let before = fixture.bytes();

    let err = edit_with_config(
        &fixture.file,
        &fixture.config,
        &password("wrong password"),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| panic!("editor must not spawn when unlock fails"),
    )
    .expect_err("wrong password must fail");

    assert!(
        matches!(err, Error::AuthFailed),
        "unexpected error: {err:?}"
    );
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn editor_failure_leaves_file_unchanged() {
    let fixture = Fixture::new(ORIGINAL, 1);
    let before = fixture.bytes();

    let err = edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| Err(Error::Io(io::Error::other("editor exited with failure"))),
    )
    .expect_err("editor failure must abort re-encryption");

    assert!(matches!(err, Error::Io(_)), "unexpected error: {err:?}");
    assert_eq!(fixture.bytes(), before);
    assert!(
        !lock_path(&fixture.file).exists(),
        "failed edit must remove its sidecar lock file"
    );
}

#[test]
fn successful_edit_removes_sidecar_lock_file() {
    let fixture = Fixture::new(ORIGINAL, 1);

    edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, carrier_path| overwrite_carrier(carrier_path, EDITED),
    )
    .expect("edit succeeds");

    assert!(
        !lock_path(&fixture.file).exists(),
        "completed edit must remove its sidecar lock file"
    );
}

#[test]
fn active_file_lock_is_reported_as_file_locked() {
    let fixture = Fixture::new(ORIGINAL, 1);
    let capabilities = PlatformCapabilities::system();
    let _guard = capabilities
        .try_lock_file(lock_path(&fixture.file))
        .expect("acquire sidecar lock");

    let err = edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &capabilities,
        |_, _| panic!("editor must not spawn while file is locked"),
    )
    .expect_err("contended lock must fail");

    assert!(
        matches!(err, Error::FileLocked),
        "unexpected error: {err:?}"
    );
    assert!(
        lock_path(&fixture.file).exists(),
        "a failed contender must not remove the holder's lock file"
    );
}

#[test]
fn generation_overflow_is_rejected_without_wrapping() {
    let fixture = Fixture::new(ORIGINAL, u64::MAX);
    let before = fixture.bytes();

    let err = edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, carrier_path| overwrite_carrier(carrier_path, EDITED),
    )
    .expect_err("generation overflow must be rejected");

    assert!(!matches!(err, Error::AuthFailed));
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn config_seed_tree_rejects_unknown_parent_seed() {
    let unknown_parent = [0x99u8; 16];
    let fixture = Fixture::with_file_parent_seed(ORIGINAL, 1, unknown_parent);
    let before = fixture.bytes();

    let err = edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| panic!("editor must not spawn for a seed absent from config"),
    )
    .expect_err("unknown parent seed must be rejected");

    assert!(
        matches!(err, Error::NodePathMissing),
        "unexpected error: {err:?}"
    );
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn edit_unlocks_only_the_configured_default_slot() {
    let fixture = Fixture::new(ORIGINAL, 1);
    let before = fixture.bytes();

    let slot_for = |credential: &str, salt: u8, index: u8| {
        let aad = Argon2SlotAad {
            header: SlotHeader::new(1, ARGON2_SLOT_TYPE, index, 2),
            nonce: [0x50 + index; 24],
            salt: [salt; 16],
            params: LOW_COST,
        };
        RegistrySlot::Argon2(
            Argon2Slot::new(
                secret_buf(credential),
                SecretBytes::new(fixture.root_key),
                aad,
            )
            .expect("create slot"),
        )
    };
    let store = Keystore::new(
        KeystoreHeader::new(2, 1),
        vec![
            slot_for("other slot password", 0x40, 0),
            slot_for(PASSWORD, 0x41, 1),
        ],
    )
    .expect("build two-slot keystore");
    fs::write(&fixture.config.keystore, store.to_bytes()).expect("write keystore");

    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.config_path).expect("read config"))
            .expect("parse config");
    value["slots"] = serde_json::json!([
        {"slot_index": 0, "slot_type": 1, "description": "Argon2id password slot"},
        {"slot_index": 1, "slot_type": 1, "description": "Argon2id password slot"}
    ]);
    value["default_slot"] = serde_json::json!(0);
    fs::write(
        &fixture.config_path,
        serde_json::to_vec_pretty(&value).expect("encode config"),
    )
    .expect("write config");
    let config = Config::load(&fixture.config_path).expect("load config");

    let err = edit_with_config(
        &fixture.file,
        &config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| panic!("editor must not spawn when default slot rejects the password"),
    )
    .expect_err("password for non-default slot must fail");
    assert!(
        matches!(err, Error::AuthFailed),
        "unexpected error: {err:?}"
    );
    assert_eq!(fixture.bytes(), before);

    value["default_slot"] = serde_json::json!(1);
    fs::write(
        &fixture.config_path,
        serde_json::to_vec_pretty(&value).expect("encode config"),
    )
    .expect("write config");
    let config = Config::load(&fixture.config_path).expect("load config");

    edit_with_config(
        &fixture.file,
        &config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, carrier| overwrite_carrier(carrier, EDITED),
    )
    .expect("password for default slot unlocks");
    let (plaintext, _) = fixture
        .decrypt(&password("other slot password"), &fixture.bytes())
        .expect("decrypt edited file");
    assert_eq!(plaintext.as_slice(), EDITED);
}

#[test]
fn edit_rejects_config_revision_mismatching_keystore() {
    let fixture = Fixture::new(ORIGINAL, 1);
    let before = fixture.bytes();

    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.config_path).expect("read config"))
            .expect("parse config");
    value["revision"] = serde_json::json!(2);
    fs::write(
        &fixture.config_path,
        serde_json::to_vec_pretty(&value).expect("encode"),
    )
    .expect("write mismatched config");
    let config = Config::load(&fixture.config_path).expect("load mismatched config");

    let err = edit_with_config(
        &fixture.file,
        &config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| panic!("editor must not spawn when config revision disagrees"),
    )
    .expect_err("revision mismatch must abort edit");

    assert!(
        matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("revision")),
        "unexpected error: {err:?}"
    );
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn edit_rejects_slots_mismatching_keystore() {
    let fixture = Fixture::new(ORIGINAL, 1);
    let before = fixture.bytes();

    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.config_path).expect("read config"))
            .expect("parse config");
    value["slots"][0]["slot_type"] = serde_json::json!(3);
    fs::write(
        &fixture.config_path,
        serde_json::to_vec_pretty(&value).expect("encode"),
    )
    .expect("write mismatched config");
    let config = Config::load(&fixture.config_path).expect("load mismatched config");

    let err = edit_with_config(
        &fixture.file,
        &config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| panic!("editor must not spawn when slot description disagrees"),
    )
    .expect_err("slot description mismatch must abort edit");

    assert!(
        matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("slot")),
        "unexpected error: {err:?}"
    );
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn cli_edit_fails_cleanly_without_config() {
    let fixture = Fixture::new(ORIGINAL, 1);
    fs::remove_file(&fixture.config_path).expect("remove config");
    let before = fixture.bytes();

    let output = cli_edit_output(&fixture, &["--editor", VIM_CLEAR]);
    assert!(!output.status.success(), "missing config must abort edit");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(CONFIG_FILE_NAME),
        "error must name missing config: {stderr}"
    );
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn run_with_config_and_prompt_uses_prompted_password_and_config_default_editor() {
    if !vim_available() {
        return;
    }
    let fixture = Fixture::new(ORIGINAL, 3);
    let args = EditArgs {
        file: fixture.file.clone(),
        editor: None,
    };

    run_with_config_and_prompt(
        &args,
        &fixture.config_path,
        &PlatformCapabilities::system(),
        || Ok(PASSWORD.to_owned()),
    )
    .expect("prompted password unlocks keystore and config default editor runs");

    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &fixture.bytes())
        .expect("decrypt edited file");
    assert!(plaintext.is_empty(), "default editor deleted all content");
    assert_eq!(header.generation(), 4);
}

#[test]
fn run_with_prompt_reports_auth_failed_for_wrong_password() {
    if !vim_available() {
        return;
    }
    let fixture = Fixture::new(ORIGINAL, 3);
    let before = fixture.bytes();
    let args = EditArgs {
        file: fixture.file.clone(),
        editor: None,
    };

    let err = run_with_config_and_prompt(
        &args,
        &fixture.config_path,
        &PlatformCapabilities::system(),
        || Ok("wrong password".to_owned()),
    )
    .expect_err("wrong prompted password must fail");

    assert!(
        matches!(err, Error::AuthFailed),
        "unexpected error: {err:?}"
    );
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn resolve_editor_rejects_invalid_cli_and_config_editors_without_prompting() {
    let fixture = Fixture::new(ORIGINAL, 1).with_default_editor(Some("code"));
    let capabilities = PlatformCapabilities::system();
    let args = EditArgs {
        file: fixture.file.clone(),
        editor: None,
    };

    let err = run_with_config_and_prompt(&args, &fixture.config_path, &capabilities, || {
        panic!("prompt must not run when config editor is rejected")
    })
    .expect_err("GUI editor in config must be rejected");
    assert!(
        err.to_string().contains("GUI editor"),
        "unexpected error: {err}"
    );

    let valid = Fixture::new(ORIGINAL, 1);
    let args = EditArgs {
        file: valid.file.clone(),
        editor: Some("sh".to_owned()),
    };
    let err = run_with_config_and_prompt(&args, &valid.config_path, &capabilities, || {
        panic!("prompt must not run when cli editor is rejected")
    })
    .expect_err("shell editor on CLI must be rejected");
    assert!(
        err.to_string().contains("shell or interpreter"),
        "unexpected error: {err}"
    );
}

#[test]
fn cli_edit_uses_config_default_editor_and_secure_prompt() {
    if !script_available() || !vim_available() {
        return;
    }
    let fixture = Fixture::new(ORIGINAL, 3);
    let mut child = spawn_pty_cli_edit(&fixture, &[]);
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .expect("write password through pty");

    let status = child.wait().expect("wait for sealedit edit");
    assert!(status.success(), "CLI edit with secure prompt must succeed");

    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &fixture.bytes())
        .expect("decrypt edited file");
    assert!(
        plaintext.is_empty(),
        "config default editor deleted content"
    );
    assert_eq!(header.generation(), 4);
}

#[test]
fn cli_edit_editor_flag_overrides_config_default_editor() {
    if !script_available() || !vim_available() {
        return;
    }
    let fixture = Fixture::new(ORIGINAL, 3).with_default_editor(Some("nano"));
    let mut child = spawn_pty_cli_edit(&fixture, &["--editor", VIM_CLEAR]);
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .expect("write password through pty");

    let status = child.wait().expect("wait for sealedit edit");
    assert!(
        status.success(),
        "CLI edit with --editor override must succeed"
    );

    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &fixture.bytes())
        .expect("decrypt edited file");
    assert!(plaintext.is_empty());
    assert_eq!(header.generation(), 4);
}

#[test]
fn edit_renames_unsuffixed_file_and_exposes_original_name_to_editor() {
    let fixture = Fixture::new(ORIGINAL, 7);
    let legacy = fixture.dir.path().join("notes.md");
    fs::rename(&fixture.file, &legacy).expect("move encrypted file to unsuffixed path");

    edit_with_config(
        &legacy,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |session, carrier_path| {
            assert_eq!(
                carrier_path.file_name().and_then(|name| name.to_str()),
                Some("notes.md")
            );
            assert_eq!(session.tmpdir().path().join("notes.md"), carrier_path);
            assert_eq!(fs::read(carrier_path).expect("read carrier"), ORIGINAL);
            overwrite_carrier(carrier_path, EDITED)
        },
    )
    .expect("edit flow renames legacy path");

    assert!(!legacy.exists(), "unsuffixed file must be renamed");
    let sealed = fixture.dir.path().join("notes.md.sealed");
    assert!(sealed.exists(), "renamed file must carry .sealed suffix");
    let (plaintext, header) = fixture
        .decrypt(
            &password(PASSWORD),
            &fs::read(&sealed).expect("read renamed file"),
        )
        .expect("decrypt renamed file");
    assert_eq!(plaintext.as_slice(), EDITED);
    assert_eq!(header.generation(), 8);
    assert!(!lock_path(&sealed).exists());
}

#[test]
fn edit_creates_new_unsuffixed_file_with_sealed_suffix() {
    let fixture = Fixture::new(ORIGINAL, 7);
    let target = fixture.dir.path().join("notes.md");

    edit_with_config(
        &target,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |session, carrier_path| {
            assert_eq!(
                carrier_path.file_name().and_then(|name| name.to_str()),
                Some("notes.md")
            );
            assert_eq!(session.tmpdir().path().join("notes.md"), carrier_path);
            overwrite_carrier(carrier_path, EDITED)
        },
    )
    .expect("edit creates a new suffixed file");

    assert!(!target.exists(), "unsuffixed path must not remain");
    let sealed = fixture.dir.path().join("notes.md.sealed");
    let (plaintext, header) = fixture
        .decrypt(
            &password(PASSWORD),
            &fs::read(&sealed).expect("read new sealed file"),
        )
        .expect("decrypt new sealed file");
    assert_eq!(plaintext.as_slice(), EDITED);
    assert_eq!(header.generation(), 1);
}

#[test]
fn edit_uses_existing_sealed_sibling_when_unsuffixed_path_is_missing() {
    let fixture = Fixture::new(ORIGINAL, 7);
    let target = fixture.dir.path().join("notes.md");
    let sealed = fixture.dir.path().join("notes.md.sealed");
    fs::rename(&fixture.file, &sealed).expect("move encrypted file to sealed sibling");

    edit_with_config(
        &target,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |session, carrier_path| {
            assert_eq!(
                carrier_path.file_name().and_then(|name| name.to_str()),
                Some("notes.md")
            );
            assert_eq!(session.tmpdir().path().join("notes.md"), carrier_path);
            assert_eq!(fs::read(carrier_path).expect("read carrier"), ORIGINAL);
            overwrite_carrier(carrier_path, EDITED)
        },
    )
    .expect("edit finds existing sealed sibling");

    let (plaintext, header) = fixture
        .decrypt(
            &password(PASSWORD),
            &fs::read(&sealed).expect("read sealed file"),
        )
        .expect("decrypt sealed file");
    assert_eq!(plaintext.as_slice(), EDITED);
    assert_eq!(header.generation(), 8);
    assert!(!target.exists());
}

#[test]
fn edit_creates_new_encrypted_file_when_missing() {
    let fixture = Fixture::new(ORIGINAL, 7);
    fs::remove_file(&fixture.file).expect("remove target");
    let capabilities = PlatformCapabilities::system();

    edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &capabilities,
        |_, carrier_path| {
            assert_eq!(
                fs::read(carrier_path).expect("read empty carrier"),
                b"",
                "new file starts with an empty carrier"
            );
            overwrite_carrier(carrier_path, EDITED)
        },
    )
    .expect("edit creates a new encrypted file");

    let updated = fixture.bytes();
    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &updated)
        .expect("decrypt newly created file");
    assert_eq!(plaintext.as_slice(), EDITED);
    assert_eq!(header.generation(), 1);
    assert_eq!(header.aead_id(), 0x01);
    assert_eq!(header.parent_seed(), &fixture.parent_seed);
    assert_ne!(header.leaf_seed(), &fixture.leaf_seed);
    assert_eq!(updated.len(), header.header_len() + EDITED.len() + 16);
}

#[test]
fn edit_creates_valid_empty_encrypted_file_when_editor_changes_nothing() {
    let fixture = Fixture::new(ORIGINAL, 7);
    fs::remove_file(&fixture.file).expect("remove target");

    edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| Ok(()),
    )
    .expect("editor leaving carrier empty creates an empty file");

    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &fixture.bytes())
        .expect("decrypt empty new file");
    assert!(plaintext.is_empty());
    assert_eq!(header.generation(), 1);
}

#[test]
fn editor_failure_does_not_create_missing_file() {
    let fixture = Fixture::new(ORIGINAL, 7);
    fs::remove_file(&fixture.file).expect("remove target");

    let err = edit_with_config(
        &fixture.file,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| Err(Error::Io(io::Error::other("editor exited with failure"))),
    )
    .expect_err("editor failure must abort creation");

    assert!(matches!(err, Error::Io(_)), "unexpected error: {err:?}");
    assert!(!fixture.file.exists(), "failed edit must not create target");
}

#[test]
fn edit_missing_parent_directory_reports_path() {
    let fixture = Fixture::new(ORIGINAL, 7);
    let missing = fixture.dir.path().join("missing").join("secret.sedit");

    let err = edit_with_config(
        &missing,
        &fixture.config,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| panic!("editor must not spawn when parent directory is missing"),
    )
    .expect_err("missing parent directory must fail");

    assert!(matches!(err, Error::Io(_)), "unexpected error: {err:?}");
    assert!(
        err.to_string().contains(&missing.display().to_string()),
        "error must name the target path: {err}"
    );
    assert!(!missing.exists());
}

#[test]
fn cli_edit_creates_new_file_via_pty() {
    if !script_available() || !vim_available() {
        return;
    }
    let fixture = Fixture::new(ORIGINAL, 7);
    fs::remove_file(&fixture.file).expect("remove target");
    let mut child = spawn_pty_cli_edit(&fixture, &[]);
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .expect("write password through pty");

    let status = child.wait().expect("wait for sealedit edit");
    assert!(status.success(), "CLI edit must create missing file");

    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &fixture.bytes())
        .expect("decrypt newly created file");
    assert!(plaintext.is_empty());
    assert_eq!(header.generation(), 1);
    assert!(!lock_path(&fixture.file).exists());
}

#[test]
fn cli_edit_falls_back_to_env_editor_when_config_editor_missing() {
    if !script_available() || !vim_available() {
        return;
    }
    let fixture = Fixture::new(ORIGINAL, 3).with_default_editor(None);
    let mut child = spawn_pty_cli_edit(&fixture, &[]);
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .expect("write password through pty");

    let status = child.wait().expect("wait for sealedit edit");
    assert!(
        status.success(),
        "CLI edit with env editor fallback must succeed"
    );

    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &fixture.bytes())
        .expect("decrypt edited file");
    assert!(plaintext.is_empty());
    assert_eq!(header.generation(), 4);
}

#[test]
fn cli_rejects_removed_password_flags() {
    let fixture = Fixture::new(ORIGINAL, 1);
    for flag in ["--keystore", "--password-file"] {
        let output = cli_edit_output(&fixture, &[flag, "value"]);
        assert!(!output.status.success(), "removed flag {flag} must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("unexpected argument"),
            "unexpected message for {flag}: {stderr}"
        );
    }
}
