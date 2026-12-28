//! Configuration file schema for a sealedit installation.
//!
//! The config records the keystore revision, the keystore location, the default
//! slot used by commands such as `edit`, the default editor command, the
//! parent-child relationships between 16-byte seeds used by [`ConfigSeedTree`],
//! and one description per keystore slot. Seeds are encoded as standard base64
//! strings. Slot selection and descriptions are config metadata; the v1 binary
//! slot layout in `docs/FORMAT.md` remains unchanged.

use std::io;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sealedit_core::error::{Error, Result};
use sealedit_core::header::SEED_LEN;
use sealedit_core::hkdf::walk_tree;
use sealedit_core::keystore::Keystore;
use sealedit_core::secret::SecretBytes;
use sealedit_core::seed::{ConfigSeedTree, Seed, SeedParent, SeedTree};
use sealedit_core::slot::{ARGON2_SLOT_TYPE, Slot};
use serde::{Deserialize, Serialize};

/// Name of the config file inside the sealedit config directory.
pub const CONFIG_FILE_NAME: &str = "config.json";

/// Name of the keystore file inside the sealedit config directory.
pub const KEYSTORE_FILE_NAME: &str = "keystore.bin";

/// On-disk configuration for one sealedit installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// Keystore revision; must equal the revision in the keystore header.
    pub revision: u64,
    /// Zero-based index of the slot commands such as `edit` unlock by default.
    pub default_slot: u8,
    /// Path to the keystore holding the password-wrapped root key.
    pub keystore: PathBuf,
    /// Default seed for the current user on this machine, base64-encoded.
    pub default_seed: String,
    /// Parent-child seed links loaded into [`ConfigSeedTree`].
    pub seed_paths: Vec<SeedPathEntry>,
    /// Default external editor command, or `None` to use environment variables.
    #[serde(default)]
    pub default_editor: Option<String>,
    /// One description per keystore slot, keyed by slot index and slot type.
    pub slots: Vec<SlotDescriptionEntry>,
}

/// One recorded parent-child link in the seed tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedPathEntry {
    /// Base64-encoded 16-byte seed.
    pub seed: String,
    /// Base64-encoded parent seed, or `None` for a direct child of the root key.
    #[serde(default)]
    pub parent: Option<String>,
}

/// Human-readable description recorded in `config.json` for one keystore slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotDescriptionEntry {
    /// Zero-based position of the slot in the keystore.
    pub slot_index: u8,
    /// Slot scheme id (`slot_type`) of this keystore slot.
    pub slot_type: u8,
    /// Description shown for the slot; defaults to the type's label for now.
    pub description: String,
}

/// Return the default description for a registered `slot_type`, or `None` for
/// unknown or reserved ids.
pub fn default_slot_description(slot_type: u8) -> Option<&'static str> {
    match slot_type {
        ARGON2_SLOT_TYPE => Some("Argon2id password slot"),
        0x02 => Some("AES-256-GCM-SIV slot"),
        0x03 => Some("Hybrid encapsulation slot (ML-KEM-768 + XChaCha20-Poly1305)"),
        _ => None,
    }
}

/// Build default descriptions for every slot in `keystore`, in keystore order.
pub fn default_slot_descriptions(keystore: &Keystore) -> Vec<SlotDescriptionEntry> {
    keystore
        .slots()
        .iter()
        .enumerate()
        .map(|(index, slot)| SlotDescriptionEntry {
            slot_index: index as u8,
            slot_type: slot.slot_type(),
            description: default_slot_description(slot.slot_type())
                .expect("registered slot must have a default description")
                .to_owned(),
        })
        .collect()
}

impl Config {
    /// Build a fresh config whose only recorded seed is the default seed,
    /// directly under the root key, with the keystore's revision and slot
    /// descriptions.
    pub fn new(
        keystore: PathBuf,
        default_seed: Seed,
        revision: u64,
        default_slot: u8,
        slots: Vec<SlotDescriptionEntry>,
    ) -> Self {
        let seed = STANDARD.encode(default_seed);
        Self {
            revision,
            default_slot,
            keystore,
            default_seed: seed.clone(),
            seed_paths: vec![SeedPathEntry { seed, parent: None }],
            default_editor: None,
            slots,
        }
    }

    /// Set the default editor command recorded in `config.json`.
    pub fn with_default_editor(mut self, editor: Option<String>) -> Self {
        self.default_editor = editor;
        self
    }

    /// Encode the config as pretty-printed JSON with a trailing newline.
    pub fn encode(&self) -> Result<String> {
        let mut json =
            serde_json::to_string_pretty(self).map_err(|err| Error::Io(io::Error::other(err)))?;
        json.push('\n');
        Ok(json)
    }

    /// Parse and validate a config from its JSON encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let config: Self =
            serde_json::from_slice(bytes).map_err(|err| Error::Io(io::Error::other(err)))?;
        config.default_seed()?;
        config.seed_tree()?;
        config.validate_slots()?;
        config.validate_default_slot(config.slots.len())?;
        Ok(config)
    }

    /// Check that the config's revision, default slot and slot descriptions
    /// agree with the parsed keystore.
    pub fn validate_against_keystore(&self, keystore: &Keystore) -> Result<()> {
        if self.revision != keystore.header().revision() {
            return Err(invalid_config(format!(
                "config revision {} does not match keystore revision {}",
                self.revision,
                keystore.header().revision()
            )));
        }
        self.validate_slots()?;
        let slots = keystore.slots();
        self.validate_default_slot(slots.len())?;
        if self.slots.len() != slots.len() {
            return Err(invalid_config(format!(
                "config has {} slots but keystore has {} slots",
                self.slots.len(),
                slots.len()
            )));
        }
        for (index, (entry, slot)) in self.slots.iter().zip(slots.iter()).enumerate() {
            if usize::from(entry.slot_index) != index || entry.slot_type != slot.slot_type() {
                return Err(invalid_config(format!(
                    "slot at index {index} does not match keystore slot type {}",
                    slot.slot_type()
                )));
            }
        }
        Ok(())
    }

    fn validate_default_slot(&self, slot_count: usize) -> Result<()> {
        if usize::from(self.default_slot) >= slot_count {
            return Err(invalid_config(format!(
                "default_slot {} is out of range for {slot_count} slots",
                self.default_slot
            )));
        }
        Ok(())
    }

    fn validate_slots(&self) -> Result<()> {
        if self.slots.is_empty() {
            return Err(invalid_config("slots must not be empty"));
        }
        for (expected_index, entry) in self.slots.iter().enumerate() {
            if usize::from(entry.slot_index) != expected_index {
                return Err(invalid_config(format!(
                    "slot index must be {expected_index}, got {}",
                    entry.slot_index
                )));
            }
            if default_slot_description(entry.slot_type).is_none() {
                return Err(invalid_config(format!(
                    "unknown slot type in slots: {}",
                    entry.slot_type
                )));
            }
            if entry.description.trim().is_empty() {
                return Err(invalid_config(format!(
                    "slot description at index {} must not be empty",
                    entry.slot_index
                )));
            }
        }
        Ok(())
    }

    /// Load and validate a config file from `path`.
    pub fn load(path: &Path) -> Result<Self> {
        Self::decode(&crate::read_file(path)?)
    }

    /// Decode the default seed.
    pub fn default_seed(&self) -> Result<Seed> {
        decode_seed(&self.default_seed)
    }

    /// Build and validate the seed tree described by `seed_paths`.
    ///
    /// Every entry must decode to a 16-byte seed, the default seed must
    /// be a root-level entry, and every recorded seed must resolve to a path of
    /// at most [`sealedit_core::types::MAX_NODE_DEPTH`] steps without cycles or
    /// missing ancestors.
    pub fn seed_tree(&self) -> Result<ConfigSeedTree> {
        let default = self.default_seed()?;
        let mut tree = ConfigSeedTree::new();
        for entry in &self.seed_paths {
            let seed = decode_seed(&entry.seed)?;
            let parent = entry.parent.as_deref().map(decode_seed).transpose()?;
            tree.insert(seed, parent);
        }
        if tree.parent_of(&default) != SeedParent::Root {
            return Err(invalid_config(
                "default seed must be a direct child of the root key in seed_paths",
            ));
        }
        // Use a neutral placeholder root only to validate tree topology.
        let placeholder = SecretBytes::<32>::new([0u8; 32]);
        for entry in &self.seed_paths {
            let seed = decode_seed(&entry.seed)?;
            walk_tree(&placeholder, &tree, &seed)?;
        }
        Ok(tree)
    }
}

fn decode_seed(encoded: &str) -> Result<Seed> {
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|err| invalid_config(format!("invalid base64 seed: {err}")))?;
    let len = bytes.len();
    bytes.try_into().map_err(|_| {
        invalid_config(format!(
            "invalid seed length: expected {SEED_LEN}, got {len}"
        ))
    })
}

fn invalid_config(message: impl Into<String>) -> Error {
    Error::Io(io::Error::new(io::ErrorKind::InvalidData, message.into()))
}

#[cfg(test)]
mod tests {
    use super::{
        CONFIG_FILE_NAME, Config, SlotDescriptionEntry, decode_seed, default_slot_description,
    };
    use base64::Engine as _;
    use sealedit_core::error::Error;
    use sealedit_core::seed::SeedTree;
    use sealedit_core::slot::ARGON2_SLOT_TYPE;

    fn default_descriptions() -> Vec<SlotDescriptionEntry> {
        vec![SlotDescriptionEntry {
            slot_index: 0,
            slot_type: ARGON2_SLOT_TYPE,
            description: default_slot_description(ARGON2_SLOT_TYPE)
                .expect("argon2 default description")
                .to_owned(),
        }]
    }

    #[test]
    fn new_config_encodes_default_seed_as_root_entry() {
        let seed = [0x42u8; 16];
        let config = Config::new(
            "/tmp/keystore.bin".into(),
            seed,
            1,
            0,
            default_descriptions(),
        );

        assert_eq!(config.default_seed().expect("decode default"), seed);
        assert_eq!(config.seed_paths.len(), 1);
        assert_eq!(
            decode_seed(&config.seed_paths[0].seed).expect("decode entry"),
            seed
        );
        assert!(config.seed_paths[0].parent.is_none());

        let encoded = config.encode().expect("encode config");
        assert!(encoded.ends_with('\n'));
        let decoded = Config::decode(encoded.as_bytes()).expect("decode config");
        assert_eq!(decoded, config);
        assert_eq!(
            decoded.seed_tree().expect("seed tree").parent_of(&seed),
            sealedit_core::seed::SeedParent::Root
        );
        assert_eq!(CONFIG_FILE_NAME, "config.json");
    }

    #[test]
    fn default_editor_round_trips_and_absent_field_decodes_as_none() {
        let seed = [0x42u8; 16];
        let config = Config::new(
            "/tmp/keystore.bin".into(),
            seed,
            1,
            0,
            default_descriptions(),
        )
        .with_default_editor(Some("vim -u NONE".into()));

        let encoded = config.encode().expect("encode config");
        assert_eq!(
            Config::decode(encoded.as_bytes()).expect("decode config"),
            config
        );

        let encoded_seed = base64::engine::general_purpose::STANDARD.encode(seed);
        let without_editor = format!(
            "{{\"revision\":1,\"default_slot\":0,\"keystore\":\"/tmp/keystore.bin\",\"default_seed\":\"{encoded_seed}\",\"seed_paths\":[{{\"seed\":\"{encoded_seed}\"}}],\"slots\":[{{\"slot_index\":0,\"slot_type\":1,\"description\":\"Argon2id password slot\"}}]}}"
        );
        let decoded =
            Config::decode(without_editor.as_bytes()).expect("config without editor decodes");
        assert_eq!(decoded.default_editor, None);
    }

    #[test]
    fn default_description_covers_every_registered_slot_type() {
        assert_eq!(
            super::default_slot_description(ARGON2_SLOT_TYPE),
            Some("Argon2id password slot")
        );
        assert_eq!(
            super::default_slot_description(0x02),
            Some("AES-256-GCM-SIV slot")
        );
        assert_eq!(
            super::default_slot_description(0x03),
            Some("Hybrid encapsulation slot (ML-KEM-768 + XChaCha20-Poly1305)")
        );
        assert_eq!(super::default_slot_description(0x00), None);
        assert_eq!(super::default_slot_description(0xff), None);
    }

    #[test]
    fn decode_requires_default_slot_referencing_an_existing_slot() {
        let encoded_seed = base64::engine::general_purpose::STANDARD.encode([0x42u8; 16]);
        let base = format!(
            "{{\"revision\":1,\"keystore\":\"/tmp/keystore.bin\",\"default_seed\":\"{encoded_seed}\",\"seed_paths\":[{{\"seed\":\"{encoded_seed}\"}}],\"slots\":[{{\"slot_index\":0,\"slot_type\":1,\"description\":\"Argon2id password slot\"}}]}}"
        );
        assert!(
            matches!(Config::decode(base.as_bytes()), Err(Error::Io(_))),
            "config without default_slot must be rejected"
        );

        let with_valid = base.replacen("\"slots\":", "\"default_slot\":0,\"slots\":", 1);
        let config = Config::decode(with_valid.as_bytes()).expect("default_slot 0 decodes");
        let encoded = config.encode().expect("encode config");
        let value: serde_json::Value = serde_json::from_str(&encoded).expect("parse JSON");
        assert_eq!(value["default_slot"], 0);

        let out_of_range = base.replacen("\"slots\":", "\"default_slot\":1,\"slots\":", 1);
        assert!(
            matches!(Config::decode(out_of_range.as_bytes()), Err(Error::Io(_))),
            "default_slot beyond slots must be rejected"
        );
    }

    #[test]
    fn decode_requires_revision_and_slots() {
        let encoded_seed = base64::engine::general_purpose::STANDARD.encode([0x42u8; 16]);
        let base = format!(
            "{{\"keystore\":\"/tmp/keystore.bin\",\"default_seed\":\"{encoded_seed}\",\"seed_paths\":[{{\"seed\":\"{encoded_seed}\"}}]}}"
        );
        assert!(
            matches!(Config::decode(base.as_bytes()), Err(Error::Io(_))),
            "legacy config without revision and descriptions must be rejected"
        );

        let with_revision_only = format!(
            "{{\"revision\":1,\"keystore\":\"/tmp/keystore.bin\",\"default_seed\":\"{encoded_seed}\",\"seed_paths\":[{{\"seed\":\"{encoded_seed}\"}}]}}"
        );
        assert!(
            matches!(
                Config::decode(with_revision_only.as_bytes()),
                Err(Error::Io(_))
            ),
            "config without slot descriptions must be rejected"
        );
    }

    #[test]
    fn encode_persists_revision_and_default_slots() {
        let encoded_seed = base64::engine::general_purpose::STANDARD.encode([0x42u8; 16]);
        let input = format!(
            "{{\"revision\":7,\"default_slot\":0,\"keystore\":\"/tmp/keystore.bin\",\"default_seed\":\"{encoded_seed}\",\"seed_paths\":[{{\"seed\":\"{encoded_seed}\"}}],\"slots\":[{{\"slot_index\":0,\"slot_type\":1,\"description\":\"Argon2id password slot\"}}]}}"
        );
        let config = Config::decode(input.as_bytes()).expect("config with revision decodes");
        let encoded = config.encode().expect("encode config");
        let value: serde_json::Value = serde_json::from_str(&encoded).expect("parse JSON");
        assert_eq!(value["revision"], 7);
        assert_eq!(value["default_slot"], 0);
        assert_eq!(value["slots"][0]["slot_index"], 0);
        assert_eq!(value["slots"][0]["slot_type"], 1);
        assert_eq!(value["slots"][0]["description"], "Argon2id password slot");
        assert!(value.get("slot_descriptions").is_none());
    }

    #[test]
    fn decode_rejects_malformed_seeds_and_invalid_topology() {
        let valid = Config::new(
            "/tmp/keystore.bin".into(),
            [1u8; 16],
            1,
            0,
            default_descriptions(),
        );

        let mut bad_seed = valid.clone();
        bad_seed.default_seed = "not base64!!!".into();
        assert!(matches!(
            Config::decode(bad_seed.encode().unwrap().as_bytes()),
            Err(Error::Io(_))
        ));

        let mut wrong_len = valid.clone();
        wrong_len.default_seed = base64::engine::general_purpose::STANDARD.encode([1u8; 15]);
        assert!(matches!(
            Config::decode(wrong_len.encode().unwrap().as_bytes()),
            Err(Error::Io(_))
        ));

        let mut missing_default = valid.clone();
        missing_default.seed_paths.clear();
        assert!(matches!(
            Config::decode(missing_default.encode().unwrap().as_bytes()),
            Err(Error::Io(_))
        ));

        let mut missing_ancestor = valid;
        missing_ancestor.seed_paths.push(super::SeedPathEntry {
            seed: base64::engine::general_purpose::STANDARD.encode([2u8; 16]),
            parent: Some(base64::engine::general_purpose::STANDARD.encode([3u8; 16])),
        });
        assert!(matches!(
            Config::decode(missing_ancestor.encode().unwrap().as_bytes()),
            Err(Error::NodePathMissing)
        ));
    }
}
