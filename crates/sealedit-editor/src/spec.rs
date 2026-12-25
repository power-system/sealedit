//! Shell-free editor command specifications and editor-specific errors.

use std::ffi::OsString;
use std::time::Duration;

use thiserror::Error;

use sealedit_core::error::Error;

/// Default time to wait for an interactive editor before killing it.
pub const DEFAULT_EDITOR_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Errors produced while parsing, classifying or running an external editor.
#[derive(Debug, Error)]
pub enum EditorError {
    #[error("editor specification is empty")]
    EmptySpec,

    #[error("editor specification contains unsafe shell metacharacters")]
    UnsafeSpec,

    #[error("GUI editor is not permitted: {0}")]
    GuiEditor(String),

    #[error("shell or interpreter is not permitted as an editor: {0}")]
    ShellNotAllowed(String),

    #[error("editor is not in the terminal editor allowlist: {0}")]
    UntrustedEditor(String),

    #[error("editor exited with failure status: {0}")]
    EditorExit(std::process::ExitStatus),

    #[error(transparent)]
    Core(#[from] Error),
}

impl From<std::io::Error> for EditorError {
    fn from(error: std::io::Error) -> Self {
        Self::Core(Error::Io(error))
    }
}

/// An unvalidated editor command split into program and arguments.
///
/// Parsing never invokes a shell: tokens are split on whitespace and executed
/// directly only after [`validate_spec`](crate::rules::validate_spec) accepts them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorSpec {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub timeout: Duration,
}

impl EditorSpec {
    /// Create a spec for `program` with no extra arguments.
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            timeout: DEFAULT_EDITOR_TIMEOUT,
        }
    }

    /// Append one argument to the spec.
    pub fn with_arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Override the time limit for the editor process.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Parse a whitespace-separated editor command without shell interpretation.
    pub fn parse(command: &str) -> Result<Self, EditorError> {
        let mut tokens = command.split_whitespace();
        let program = tokens.next().ok_or(EditorError::EmptySpec)?;
        let args: Vec<OsString> = tokens.map(OsString::from).collect();
        for token in std::iter::once(program).chain(
            args.iter()
                .map(|arg| arg.to_str().expect("arguments created from &str in parse")),
        ) {
            if has_unsafe_characters(token) {
                return Err(EditorError::UnsafeSpec);
            }
        }
        Ok(Self {
            program: OsString::from(program),
            args,
            timeout: DEFAULT_EDITOR_TIMEOUT,
        })
    }

    /// Read one environment variable into an optional spec.
    ///
    /// An unset variable returns `Ok(None)`; a set but invalid value returns an
    /// error so the caller never silently falls back to a different editor.
    pub fn from_env_var(name: &str) -> Result<Option<Self>, EditorError> {
        match std::env::var(name) {
            Ok(value) => Self::parse(&value).map(Some),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(EditorError::UnsafeSpec),
        }
    }

    /// Choose the editor from `SEALEDIT_EDITOR`, `VISUAL` or `EDITOR`.
    ///
    /// The first set variable wins and is validated; no fallback happens if it
    /// names a rejected editor.
    pub fn from_env() -> Result<Self, EditorError> {
        for name in ["SEALEDIT_EDITOR", "VISUAL", "EDITOR"] {
            if let Some(spec) = Self::from_env_var(name)? {
                return Ok(spec);
            }
        }
        Err(EditorError::EmptySpec)
    }
}

fn has_unsafe_characters(token: &str) -> bool {
    token.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                ';' | '|' | '&' | '$' | '`' | '>' | '<' | '\'' | '"' | '\\'
            )
    })
}
