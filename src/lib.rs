//! Sealedit CLI implementation shared by the binary and integration tests.

pub mod config;
pub mod edit;
pub mod init;
pub mod reset_slot;

use std::fs;
use std::io;
use std::path::Path;

use sealedit_core::error::{Error, Result};

/// Read `path`, prefixing the path onto OS errors for actionable diagnostics.
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|err| io_error_with_path(path, err))
}

/// Wrap an OS error with the path it applies to.
pub(crate) fn io_error_with_path(path: &Path, err: io::Error) -> Error {
    Error::Io(io::Error::new(
        err.kind(),
        format!("{}: {err}", path.display()),
    ))
}
