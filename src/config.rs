//! Configuration file schema for a sealedit installation.
//!
//! The config records the keystore location, the default editor command and
//! the parent-child relationships between 16-byte seeds used by
//! [`ConfigSeedTree`]. Seeds are encoded as standard base64 strings.

use std::io;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sealedit_core::error::{Error, Result};
use sealedit_core::header::SEED_LEN;
use sealedit_core::hkdf::walk_tree;
use sealedit_core::secret::SecretBytes;
use sealedit_core::seed::{ConfigSeedTree, Seed, SeedParent, SeedTree};
use serde::{Deserialize, Serialize};

/// Name of the config file inside the sealedit config directory.
pub const CONFIG_FILE_NAME: &str = "config.json";

/// Name of the keystore file inside the sealedit config directory.
pub const KEYSTORE_FILE_NAME: &str = "keystore.bin";

/// On-disk configuration for one sealedit installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// Path to the keystore holding the password-wrapped root key.
    pub keystore: PathBuf,
    /// Default seed for the current user on this machine, base64-encoded.
    pub default_seed: String,
    /// Parent-child seed links loaded into [`ConfigSeedTree`].
    pub seed_paths: Vec<SeedPathEntry>,
    /// Default external editor command, or `None` to use environment variables.
    #[serde(default)]
    pub default_editor: Option<String>,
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

impl Config {
    /// Build a fresh config whose only recorded seed is the default seed,
    /// directly under the root key.
    pub fn new(keystore: PathBuf, default_seed: Seed) -> Self {
        let seed = STANDARD.encode(default_seed);
        Self {
            keystore,
            default_seed: seed.clone(),
            seed_paths: vec![SeedPathEntry { seed, parent: None }],
            default_editor: None,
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
        Ok(config)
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
    use super::{CONFIG_FILE_NAME, Config, decode_seed};
    use base64::Engine as _;
    use sealedit_core::error::Error;
    use sealedit_core::seed::SeedTree;

    #[test]
    fn new_config_encodes_default_seed_as_root_entry() {
        let seed = [0x42u8; 16];
        let config = Config::new("/tmp/keystore.bin".into(), seed);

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
    fn default_editor_round_trips_and_legacy_configs_decode_as_none() {
        let seed = [0x42u8; 16];
        let config = Config::new("/tmp/keystore.bin".into(), seed)
            .with_default_editor(Some("vim -u NONE".into()));

        let encoded = config.encode().expect("encode config");
        assert_eq!(
            Config::decode(encoded.as_bytes()).expect("decode config"),
            config
        );

        let encoded_seed = base64::engine::general_purpose::STANDARD.encode(seed);
        let legacy = format!(
            "{{\"keystore\":\"/tmp/keystore.bin\",\"default_seed\":\"{encoded_seed}\",\"seed_paths\":[{{\"seed\":\"{encoded_seed}\"}}]}}"
        );
        let decoded = Config::decode(legacy.as_bytes()).expect("legacy config decodes");
        assert_eq!(decoded.default_editor, None);
    }

    #[test]
    fn decode_rejects_malformed_seeds_and_invalid_topology() {
        let valid = Config::new("/tmp/keystore.bin".into(), [1u8; 16]);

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
