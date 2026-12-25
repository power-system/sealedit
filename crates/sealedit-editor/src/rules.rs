//! Deny-by-default rule table for external terminal editors.
//!
//! Plaintext is handed to the editor process, so GUI editors, shells,
//! interpreters and unknown programs are rejected. GUI editors are excluded
//! because they can keep plaintext in persistent state (clipboards, undo
//! caches, crash recovery, detached helper processes) after the edit session.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::spec::{EditorError, EditorSpec};

/// Classification of a program basename by the editor rule table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorRule {
    AllowTerminal,
    RejectGui,
    RejectShell,
    RejectUnknown,
}

/// Rule table keyed by exact program basename.
const RULES: &[(&str, EditorRule)] = &[
    // Terminal editors allowed to receive plaintext.
    ("vi", EditorRule::AllowTerminal),
    ("vim", EditorRule::AllowTerminal),
    ("vim.basic", EditorRule::AllowTerminal),
    ("vim.tiny", EditorRule::AllowTerminal),
    ("nvim", EditorRule::AllowTerminal),
    ("nano", EditorRule::AllowTerminal),
    ("micro", EditorRule::AllowTerminal),
    ("hx", EditorRule::AllowTerminal),
    ("helix", EditorRule::AllowTerminal),
    ("kak", EditorRule::AllowTerminal),
    ("kakoune", EditorRule::AllowTerminal),
    ("ed", EditorRule::AllowTerminal),
    ("ex", EditorRule::AllowTerminal),
    ("pico", EditorRule::AllowTerminal),
    ("joe", EditorRule::AllowTerminal),
    ("jed", EditorRule::AllowTerminal),
    ("mcedit", EditorRule::AllowTerminal),
    ("ee", EditorRule::AllowTerminal),
    ("ne", EditorRule::AllowTerminal),
    ("emacs", EditorRule::AllowTerminal),
    // GUI editors and GUI frontends.
    ("code", EditorRule::RejectGui),
    ("code-insiders", EditorRule::RejectGui),
    ("codium", EditorRule::RejectGui),
    ("vscodium", EditorRule::RejectGui),
    ("subl", EditorRule::RejectGui),
    ("sublime_text", EditorRule::RejectGui),
    ("sublime", EditorRule::RejectGui),
    ("atom", EditorRule::RejectGui),
    ("gedit", EditorRule::RejectGui),
    ("gnome-text-editor", EditorRule::RejectGui),
    ("kate", EditorRule::RejectGui),
    ("kwrite", EditorRule::RejectGui),
    ("gvim", EditorRule::RejectGui),
    ("mvim", EditorRule::RejectGui),
    ("macvim", EditorRule::RejectGui),
    ("vim-gtk", EditorRule::RejectGui),
    ("vim-gnome", EditorRule::RejectGui),
    ("nvim-qt", EditorRule::RejectGui),
    ("emacs-gtk", EditorRule::RejectGui),
    ("xemacs", EditorRule::RejectGui),
    ("textedit", EditorRule::RejectGui),
    ("notepad", EditorRule::RejectGui),
    ("notepad++", EditorRule::RejectGui),
    ("wordpad", EditorRule::RejectGui),
    ("geany", EditorRule::RejectGui),
    ("mousepad", EditorRule::RejectGui),
    ("leafpad", EditorRule::RejectGui),
    ("pluma", EditorRule::RejectGui),
    ("xed", EditorRule::RejectGui),
    ("jedit", EditorRule::RejectGui),
    ("zed", EditorRule::RejectGui),
    ("fleet", EditorRule::RejectGui),
    ("idea", EditorRule::RejectGui),
    ("pycharm", EditorRule::RejectGui),
    ("clion", EditorRule::RejectGui),
    ("goland", EditorRule::RejectGui),
    ("webstorm", EditorRule::RejectGui),
    ("libreoffice", EditorRule::RejectGui),
    ("soffice", EditorRule::RejectGui),
    // Shells, interpreters and generic launchers.
    ("sh", EditorRule::RejectShell),
    ("bash", EditorRule::RejectShell),
    ("zsh", EditorRule::RejectShell),
    ("fish", EditorRule::RejectShell),
    ("dash", EditorRule::RejectShell),
    ("ksh", EditorRule::RejectShell),
    ("csh", EditorRule::RejectShell),
    ("tcsh", EditorRule::RejectShell),
    ("cmd", EditorRule::RejectShell),
    ("powershell", EditorRule::RejectShell),
    ("pwsh", EditorRule::RejectShell),
    ("python", EditorRule::RejectShell),
    ("python3", EditorRule::RejectShell),
    ("perl", EditorRule::RejectShell),
    ("ruby", EditorRule::RejectShell),
    ("node", EditorRule::RejectShell),
    ("sudo", EditorRule::RejectShell),
    ("env", EditorRule::RejectShell),
    ("xargs", EditorRule::RejectShell),
    ("nohup", EditorRule::RejectShell),
    ("setsid", EditorRule::RejectShell),
    ("xdg-open", EditorRule::RejectShell),
    ("open", EditorRule::RejectShell),
    ("start", EditorRule::RejectShell),
];

/// Look up the rule for a program basename. Unknown names are rejected.
pub fn rule_for_program(program: &str) -> EditorRule {
    RULES
        .iter()
        .find(|(name, _)| *name == program)
        .map(|(_, rule)| *rule)
        .unwrap_or(EditorRule::RejectUnknown)
}

/// Resolve a bare program name against absolute, trusted `PATH` entries.
///
/// Relative `PATH` entries are ignored so a writable working directory cannot
/// shadow the editor.
pub fn resolve_program_name(basename: &str) -> Result<PathBuf, EditorError> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(basename);
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
    }
    Err(EditorError::UntrustedEditor(format!(
        "editor not found in trusted PATH: {basename}"
    )))
}

/// An editor that passed the rule table and is ready to spawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEditor {
    program: PathBuf,
    args: Vec<OsString>,
    timeout: Duration,
}

impl ValidatedEditor {
    /// Explicit program path, or the bare program name for a `PATH` lookup at spawn.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Extra arguments supplied by the caller.
    pub fn args(&self) -> &[OsString] {
        &self.args
    }

    /// Maximum time the editor may run.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Validate a spec against the editor rule table.
pub fn validate_spec(spec: &EditorSpec) -> Result<ValidatedEditor, EditorError> {
    let program_str = spec
        .program
        .to_str()
        .ok_or_else(|| EditorError::UntrustedEditor("non-UTF-8 editor program".to_owned()))?;
    if program_str.is_empty() {
        return Err(EditorError::EmptySpec);
    }
    let program_path = Path::new(program_str);
    if !program_path.is_absolute() && program_path.components().count() > 1 {
        return Err(EditorError::UntrustedEditor(program_str.to_owned()));
    }
    let basename = program_path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| EditorError::UntrustedEditor(program_str.to_owned()))?;

    check_rule(rule_for_program(basename), basename)?;
    check_args(basename, &spec.args)?;

    let program = if program_path.is_absolute() {
        let target_rule = symlink_target_rule(program_path);
        if matches!(target_rule, EditorRule::RejectGui | EditorRule::RejectShell) {
            check_rule(target_rule, program_str)?;
        }
        program_path.to_path_buf()
    } else {
        PathBuf::from(basename)
    };

    Ok(ValidatedEditor {
        program,
        args: spec.args.clone(),
        timeout: spec.timeout,
    })
}

fn check_rule(rule: EditorRule, name: &str) -> Result<(), EditorError> {
    match rule {
        EditorRule::AllowTerminal => Ok(()),
        EditorRule::RejectGui => Err(EditorError::GuiEditor(name.to_owned())),
        EditorRule::RejectShell => Err(EditorError::ShellNotAllowed(name.to_owned())),
        EditorRule::RejectUnknown => Err(EditorError::UntrustedEditor(name.to_owned())),
    }
}

fn check_args(basename: &str, args: &[OsString]) -> Result<(), EditorError> {
    for arg in args {
        let text = arg.to_str().ok_or(EditorError::UnsafeSpec)?;
        if text.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    ';' | '|' | '&' | '$' | '`' | '>' | '<' | '\'' | '"' | '\\'
                )
        }) {
            return Err(EditorError::UnsafeSpec);
        }
        if text == "-g" || text == "--gui" || text.starts_with("--gui=") {
            return Err(EditorError::GuiEditor(basename.to_owned()));
        }
    }
    if basename == "emacs"
        && !args
            .iter()
            .any(|arg| arg == "-nw" || arg == "--no-window-system")
    {
        return Err(EditorError::GuiEditor(format!(
            "{basename} requires -nw or --no-window-system for terminal mode"
        )));
    }
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Follow a symlink chain (without requiring the target to exist) and return the
/// rule for the final target name, if that name is in the rule table.
fn symlink_target_rule(path: &Path) -> EditorRule {
    let mut current = path.to_path_buf();
    for _ in 0..8 {
        let Ok(target) = fs::read_link(&current) else {
            break;
        };
        let resolved = if target.is_absolute() {
            target
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(target)
        };
        let Some(name) = resolved.file_name().and_then(|name| name.to_str()) else {
            break;
        };
        let rule = rule_for_program(name);
        if rule != EditorRule::RejectUnknown {
            return rule;
        }
        current = resolved;
    }
    EditorRule::RejectUnknown
}
