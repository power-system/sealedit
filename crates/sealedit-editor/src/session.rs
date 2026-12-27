//! Validated editor sessions, spawn rules and bounded waiting.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use sealedit_core::error::Error;

use crate::rules::{ValidatedEditor, resolve_program_name, validate_spec};
use crate::spec::{EditorError, EditorSpec};
use crate::tmpdir::EditorTmpdir;

const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// An editor child that is killed and reaped if dropped before it exits.
///
/// This prevents a lingering editor from retaining the plaintext carrier after
/// an error or timeout.
pub struct EditorChild {
    child: Option<Child>,
}

impl EditorChild {
    /// Wrap an already spawned editor process.
    pub fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    /// Wait for the process to exit and reap it.
    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        let status = self
            .child
            .as_mut()
            .expect("editor child already reaped")
            .wait()?;
        self.child = None;
        Ok(status)
    }

    /// Poll for process exit without blocking.
    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        let status = child.try_wait()?;
        if status.is_some() {
            self.child = None;
        }
        Ok(status)
    }

    /// Kill the editor process.
    pub fn kill(&mut self) -> std::io::Result<()> {
        match self.child.as_mut() {
            Some(child) => child.kill(),
            None => Ok(()),
        }
    }
}

impl Drop for EditorChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A validated editor paired with its own isolated tmpdir.
#[derive(Debug)]
pub struct EditorSession {
    editor: ValidatedEditor,
    tmpdir: EditorTmpdir,
}

impl EditorSession {
    /// Validate `spec` and create the isolated tmpdir for one edit.
    pub fn new(spec: &EditorSpec) -> Result<Self, EditorError> {
        Ok(Self {
            editor: validate_spec(spec)?,
            tmpdir: EditorTmpdir::new()?,
        })
    }

    /// Choose and validate the editor from the process environment.
    pub fn from_env() -> Result<Self, EditorError> {
        Self::new(&EditorSpec::from_env()?)
    }

    /// The validated editor configuration.
    pub fn editor(&self) -> &ValidatedEditor {
        &self.editor
    }

    /// The isolated tmpdir for this session.
    pub fn tmpdir(&self) -> &EditorTmpdir {
        &self.tmpdir
    }

    /// Create a stable carrier path inside the isolated tmpdir.
    pub fn carrier_link(&self, carrier_path: &Path) -> Result<PathBuf, EditorError> {
        self.tmpdir.carrier_link(carrier_path)
    }

    /// Create a carrier path named `file_name` inside the isolated tmpdir.
    pub fn carrier_link_named(
        &self,
        carrier_path: &Path,
        file_name: &str,
    ) -> Result<PathBuf, EditorError> {
        self.tmpdir.carrier_link_named(carrier_path, file_name)
    }

    /// Build the editor command with isolated environment and carrier argument.
    ///
    /// A `{file}` argument is replaced with `carrier_path`; otherwise the
    /// carrier path is appended as the last argument.
    pub fn command_for(&self, carrier_path: &Path) -> Command {
        self.command_with_program(self.editor.program(), carrier_path)
    }

    fn command_with_program(&self, program: &Path, carrier_path: &Path) -> Command {
        let mut command = Command::new(program);
        let mut substituted = false;
        for arg in self.editor.args() {
            if arg == "{file}" {
                command.arg(carrier_path);
                substituted = true;
            } else {
                command.arg(arg);
            }
        }
        if !substituted {
            command.arg(carrier_path);
        }
        self.tmpdir.configure_command(&mut command);
        command
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        command
    }

    /// Spawn the editor on `carrier_path`.
    ///
    /// The returned guard kills and reaps the process if dropped before exit,
    /// so an error path cannot leave an editor holding the carrier open.
    pub fn spawn(&self, carrier_path: &Path) -> Result<EditorChild, EditorError> {
        let program = if self.editor.program().is_absolute() {
            self.editor.program().to_path_buf()
        } else {
            let name = self
                .editor
                .program()
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(EditorError::EmptySpec)?;
            resolve_program_name(name)?
        };
        let mut command = self.command_with_program(&program, carrier_path);
        let child = command.spawn()?;
        Ok(EditorChild::new(child))
    }

    /// Wait for the editor within its configured timeout.
    pub fn wait(&self, child: &mut EditorChild) -> Result<(), EditorError> {
        wait_for_editor(child, self.editor.timeout())
    }
}

/// Poll `child` until it exits or `timeout` elapses, killing it on timeout.
pub fn wait_for_editor(child: &mut EditorChild, timeout: Duration) -> Result<(), EditorError> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(EditorError::EditorExit(status))
            };
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::EditorTimeout.into());
        }
        thread::sleep(WAIT_POLL_INTERVAL.min(remaining));
    }
}
