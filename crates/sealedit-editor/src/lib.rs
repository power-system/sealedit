//! External editor specification, spawn rules and tmpdir isolation for `sealedit`.

pub mod rules;
pub mod session;
pub mod spec;
pub mod tmpdir;

pub use rules::{EditorRule, ValidatedEditor, rule_for_program, validate_spec};
pub use session::{EditorChild, EditorSession, wait_for_editor};
pub use spec::{DEFAULT_EDITOR_TIMEOUT, EditorError, EditorSpec};
pub use tmpdir::EditorTmpdir;
