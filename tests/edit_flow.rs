//! End-to-end tests for the `edit` flow and CLI dispatcher.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio, id};
use std::time::Duration;

use sealedit::edit::edit_with_editor;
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
    file: PathBuf,
    keystore: PathBuf,
    root_key: [u8; 32],
    parent_seed: [u8; 16],
    leaf_seed: [u8; 16],
}

impl Fixture {
    fn new(plaintext: &[u8], generation: u64) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("secret.sedit");
        let keystore = dir.path().join("keystore.bin");
        let root_key_bytes = [0x22u8; 32];
        let root_key = SecretBytes::new(root_key_bytes);
        let parent_seed = [0x11u8; 16];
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
            file,
            keystore,
            root_key: root_key_bytes,
            parent_seed,
            leaf_seed,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(&self.file).expect("read encrypted file")
    }

    fn decrypt(&self, password: &SecretStr, bytes: &[u8]) -> Result<(SecretBuf, FileHeader)> {
        let (header, aad, body) = split_file(bytes).expect("parse header and body");
        let store_bytes = fs::read(&self.keystore).expect("read keystore");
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
        let key = content_key(&root_key, &self.parent_seed, &self.leaf_seed);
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

fn spawn_cli_edit(fixture: &Fixture, extra_args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_sealedit"))
        .arg("edit")
        .arg(&fixture.file)
        .arg("--keystore")
        .arg(&fixture.keystore)
        .args(extra_args)
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn sealedit edit")
}

fn vim_available() -> bool {
    Command::new("vim").arg("--version").output().is_ok()
}

#[test]
fn edit_flow_round_trips_plaintext_with_fresh_nonce_and_incremented_generation() {
    let fixture = Fixture::new(ORIGINAL, 7);
    let original_bytes = fixture.bytes();
    let (original_header, _, _) = split_file(&original_bytes).expect("original header");
    let capabilities = PlatformCapabilities::system();
    let mut saw_link_target = String::new();

    edit_with_editor(
        &fixture.file,
        &fixture.keystore,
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
                Some("plaintext.txt")
            );
            assert_eq!(session.tmpdir().path().join("plaintext.txt"), carrier_path);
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
    assert_eq!(header.parent_seed(), original_header.parent_seed());
    assert_eq!(header.leaf_seed(), original_header.leaf_seed());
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

    let err = edit_with_editor(
        &fixture.file,
        &fixture.keystore,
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

    let err = edit_with_editor(
        &fixture.file,
        &fixture.keystore,
        &password(PASSWORD),
        editor_spec(),
        &PlatformCapabilities::system(),
        |_, _| Err(Error::Io(io::Error::other("editor exited with failure"))),
    )
    .expect_err("editor failure must abort re-encryption");

    assert!(matches!(err, Error::Io(_)), "unexpected error: {err:?}");
    assert_eq!(fixture.bytes(), before);
}

#[test]
fn active_file_lock_is_reported_as_file_locked() {
    let fixture = Fixture::new(ORIGINAL, 1);
    let capabilities = PlatformCapabilities::system();
    let _guard = capabilities
        .try_lock_file(lock_path(&fixture.file))
        .expect("acquire sidecar lock");

    let err = edit_with_editor(
        &fixture.file,
        &fixture.keystore,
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
}

#[test]
fn generation_overflow_is_rejected_without_wrapping() {
    let fixture = Fixture::new(ORIGINAL, u64::MAX);
    let before = fixture.bytes();

    let err = edit_with_editor(
        &fixture.file,
        &fixture.keystore,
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
fn cli_invokes_real_editor_on_carrier_and_reencrypts() {
    if !vim_available() {
        return;
    }
    let fixture = Fixture::new(ORIGINAL, 3);
    let password_path = fixture.dir.path().join("password.txt");
    fs::write(&password_path, format!("{PASSWORD}\n")).expect("write password file");

    let status = spawn_cli_edit(
        &fixture,
        &[
            "--password-file",
            password_path.to_str().expect("utf-8 path"),
            "--editor",
            "vim -u NONE -es -c %d -c wq",
        ],
    )
    .wait()
    .expect("wait for sealedit edit");
    assert!(status.success(), "CLI edit must succeed");

    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &fixture.bytes())
        .expect("decrypt edited file");
    assert!(
        plaintext.is_empty(),
        "vim deleted all content in the carrier"
    );
    assert_eq!(header.generation(), 4);
}

#[test]
fn cli_reads_password_from_stdin_when_no_password_file_is_given() {
    if !vim_available() {
        return;
    }
    let fixture = Fixture::new(ORIGINAL, 9);
    let mut child = spawn_cli_edit(&fixture, &["--editor", "vim -u NONE -es -c %d -c wq"]);
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .expect("write password to stdin");

    let status = child.wait().expect("wait for sealedit edit");
    assert!(
        status.success(),
        "CLI edit with stdin password must succeed"
    );

    let (plaintext, header) = fixture
        .decrypt(&password(PASSWORD), &fixture.bytes())
        .expect("decrypt edited file");
    assert!(plaintext.is_empty());
    assert_eq!(header.generation(), 10);
}
