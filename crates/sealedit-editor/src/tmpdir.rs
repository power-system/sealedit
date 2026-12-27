//! Private per-edit tmpdir isolation.
//!
//! Editors may create swap, backup or crash-recovery files containing plaintext.
//! Pointing `TMPDIR`, `TMP`, `HOME` and the working directory at a fresh
//! owner-only directory keeps those artifacts inside a directory that is
//! removed when the edit session ends.

use std::path::{Path, PathBuf};
use std::process::Command;

use sealedit_core::error::Error;

use crate::spec::EditorError;

const LINK_NAME: &str = "plaintext.txt";

/// A fresh 0700 temporary directory removed on drop.
#[derive(Debug)]
pub struct EditorTmpdir {
    dir: tempfile::TempDir,
}

impl EditorTmpdir {
    /// Create an isolated directory in the system temp directory.
    pub fn new() -> Result<Self, EditorError> {
        Self::in_dir(std::env::temp_dir())
    }

    /// Create an isolated directory inside `base` (useful for tests).
    pub fn in_dir(base: impl AsRef<Path>) -> Result<Self, EditorError> {
        let dir = tempfile::Builder::new()
            .prefix("sealedit-editor-")
            .tempdir_in(base)
            .map_err(Error::Io)?;
        // tempfile uses 0700 on most platforms, but enforce owner-only access
        // explicitly so swapped plaintext cannot be read by other local users.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .map_err(Error::Io)?;
        }
        Ok(Self { dir })
    }

    /// Path of the isolated directory.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Create a stable name inside the isolated dir pointing at the carrier path.
    ///
    /// This gives editors a normal filename while keeping the underlying
    /// plaintext in the memfd carrier.
    pub fn carrier_link(&self, carrier_path: &Path) -> Result<PathBuf, EditorError> {
        self.carrier_link_named(carrier_path, LINK_NAME)
    }

    /// Create a carrier link using `file_name` as its single path component.
    ///
    /// Editors use this filename to detect the file type and syntax.
    pub fn carrier_link_named(
        &self,
        carrier_path: &Path,
        file_name: &str,
    ) -> Result<PathBuf, EditorError> {
        let name_path = Path::new(file_name);
        if file_name.is_empty()
            || name_path.components().count() != 1
            || name_path.file_name().and_then(|name| name.to_str()) != Some(file_name)
        {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "editor carrier link name must be a single file name",
            ))
            .into());
        }
        let link = self.dir.path().join(file_name);
        #[cfg(unix)]
        std::os::unix::fs::symlink(carrier_path, &link).map_err(Error::Io)?;
        #[cfg(not(unix))]
        std::fs::hard_link(carrier_path, &link).map_err(Error::Io)?;
        Ok(link)
    }

    /// Configure `command` with a cleared environment rooted in this tmpdir.
    ///
    /// GUI display variables and inherited secrets never reach the editor.
    pub fn configure_command(&self, command: &mut Command) {
        command.env_clear();
        command.current_dir(self.path());
        if let Some(term) = std::env::var_os("TERM")
            && term
                .to_str()
                .is_some_and(|s| !s.chars().any(char::is_control))
        {
            command.env("TERM", term);
        }
        command.env("HOME", self.path());
        command.env("TMPDIR", self.path());
        command.env("TMP", self.path());
    }
}
