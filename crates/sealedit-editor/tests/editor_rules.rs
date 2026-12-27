use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use sealedit_core::error::Error;
use sealedit_editor::{
    EditorChild, EditorError, EditorSession, EditorSpec, EditorTmpdir, wait_for_editor,
};

fn spec(command: &str) -> EditorSpec {
    EditorSpec::parse(command).expect("parse editor spec")
}

#[test]
fn accepted_terminal_editors_table() {
    let cases = [
        "vi",
        "vim",
        "nvim",
        "nano",
        "micro",
        "hx",
        "helix",
        "kak",
        "ed",
        "pico",
        "joe",
        "vim -u NONE",
        "nvim --clean",
        "emacs -nw",
        "emacs --no-window-system",
    ];

    for case in cases {
        let session = EditorSession::new(&spec(case))
            .unwrap_or_else(|err| panic!("expected {case} to be accepted, got {err}"));
        assert_eq!(
            session.editor().program().file_name().unwrap(),
            case.split_whitespace().next().unwrap()
        );
    }
}

#[test]
fn rejected_gui_editors_table() {
    let cases = [
        "code",
        "code --wait",
        "code-insiders",
        "codium",
        "subl",
        "sublime_text",
        "atom",
        "gedit",
        "gnome-text-editor",
        "kate",
        "gvim",
        "mvim",
        "macvim",
        "nvim-qt",
        "emacs",
        "emacs-gtk",
        "xemacs",
        "textedit",
        "notepad",
        "notepad++",
        "geany",
        "mousepad",
        "leafpad",
        "pluma",
        "xed",
        "kwrite",
        "zed",
        "fleet",
        "libreoffice",
    ];

    for case in cases {
        let err =
            EditorSession::new(&spec(case)).expect_err(&format!("expected {case} to be rejected"));
        assert!(
            matches!(err, EditorError::GuiEditor(_)),
            "expected GuiEditor for {case}, got {err:?}"
        );
    }
}

#[test]
fn rejected_shell_and_interpreter_table() {
    let cases = [
        "sh",
        "sh -c vim",
        "bash",
        "zsh",
        "fish",
        "dash",
        "powershell",
        "pwsh",
        "python3",
        "perl",
        "ruby",
        "node",
        "sudo vim",
        "env vim",
        "xargs vim",
        "nohup vim",
        "setsid vim",
        "xdg-open",
        "open",
    ];

    for case in cases {
        let err =
            EditorSession::new(&spec(case)).expect_err(&format!("expected {case} to be rejected"));
        assert!(
            matches!(err, EditorError::ShellNotAllowed(_)),
            "expected ShellNotAllowed for {case}, got {err:?}"
        );
    }
}

#[test]
fn rejected_unknown_editors_and_relative_paths() {
    let cases = ["curl", "rm", "myeditor", "./vim", "../vim", "bin/vim"];

    for case in cases {
        let err =
            EditorSession::new(&spec(case)).expect_err(&format!("expected {case} to be rejected"));
        assert!(
            matches!(err, EditorError::UntrustedEditor(_)),
            "expected UntrustedEditor for {case}, got {err:?}"
        );
    }
}

#[test]
fn gui_flags_on_terminal_editors_are_rejected() {
    for case in ["vim -g", "vim --gui", "nvim -g", "nvim --gui"] {
        let err =
            EditorSession::new(&spec(case)).expect_err(&format!("expected {case} to be rejected"));
        assert!(
            matches!(err, EditorError::GuiEditor(_)),
            "expected GuiEditor for {case}, got {err:?}"
        );
    }

    let err = EditorSession::new(&spec("emacs -q")).expect_err("emacs without -nw rejected");
    assert!(matches!(err, EditorError::GuiEditor(_)));
}

#[test]
fn shell_metacharacters_and_empty_spec_are_rejected() {
    for case in [
        "vim;rm -rf /",
        "vim | cat",
        "vim && code",
        "vim $(id)",
        "vim `id`",
        "vim > /tmp/out",
        "  ",
    ] {
        match EditorSpec::parse(case) {
            Ok(parsed) => {
                let err = EditorSession::new(&parsed)
                    .expect_err(&format!("expected {case} to be rejected"));
                assert!(
                    matches!(err, EditorError::UnsafeSpec | EditorError::EmptySpec),
                    "expected UnsafeSpec or EmptySpec for {case}, got {err:?}"
                );
            }
            Err(err) => assert!(
                matches!(err, EditorError::UnsafeSpec | EditorError::EmptySpec),
                "expected UnsafeSpec or EmptySpec for {case}, got {err:?}"
            ),
        }
    }

    let err = EditorSession::new(&EditorSpec::new("vim").with_arg("bad\rarg"))
        .expect_err("control character in argument rejected");
    assert!(matches!(err, EditorError::UnsafeSpec));
}

#[test]
fn absolute_program_paths_are_classified_by_basename() {
    let accepted = format!("{}/vim", std::env::temp_dir().display());
    let session = EditorSession::new(&spec(&accepted)).expect("absolute vim accepted");
    assert_eq!(session.editor().program(), Path::new(&accepted));

    let rejected = format!("{}/code", std::env::temp_dir().display());
    let err = EditorSession::new(&spec(&rejected)).expect_err("absolute code rejected");
    assert!(matches!(err, EditorError::GuiEditor(_)));
}

#[cfg(unix)]
#[test]
fn tempdir_is_private_and_removed_on_drop() {
    let tmpdir = EditorTmpdir::new().expect("create isolated tmpdir");
    let path = tmpdir.path().to_path_buf();
    let mode = fs::metadata(&path)
        .expect("tmpdir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700, "isolated tmpdir must be owner-only");

    let carrier = Path::new("/proc/self/fd/7");
    let link = tmpdir.carrier_link(carrier).expect("create carrier link");
    assert_eq!(fs::read_link(&link).expect("read carrier link"), carrier);
    assert_eq!(link.parent(), Some(path.as_path()));

    drop(tmpdir);
    assert!(!path.exists(), "tmpdir must be removed on drop");
}

#[cfg(unix)]
#[test]
fn named_carrier_link_uses_requested_filename_and_rejects_traversal() {
    let tmpdir = EditorTmpdir::new().expect("create isolated tmpdir");
    let carrier = Path::new("/proc/self/fd/7");
    let link = tmpdir
        .carrier_link_named(carrier, "notes.md")
        .expect("create named carrier link");
    assert_eq!(
        link.file_name().and_then(|name| name.to_str()),
        Some("notes.md")
    );
    assert_eq!(fs::read_link(&link).expect("read carrier link"), carrier);

    let err = tmpdir
        .carrier_link_named(carrier, "../escape")
        .expect_err("path traversal must be rejected");
    assert!(err.to_string().contains("single file name"));
}

#[cfg(unix)]
#[test]
fn spawn_clears_environment_and_isolates_tmpdir_and_cwd() {
    let probe_dir = EditorTmpdir::new().expect("create probe dir");
    let editor_path = probe_dir.path().join("nano");
    let mut script = fs::File::create(&editor_path).expect("create probe editor");
    script
        .write_all(
            b"#!/bin/sh\n{\n  printf 'PWD=%s\\n' \"$PWD\"\n  printf 'TMPDIR=%s\\n' \"$TMPDIR\"\n  printf 'HOME=%s\\n' \"$HOME\"\n  env\n  printf 'ARGS=%s\\n' \"$*\"\n} > \"$TMPDIR/observed.txt\"\n",
        )
        .expect("write probe script");
    drop(script);
    fs::set_permissions(&editor_path, fs::Permissions::from_mode(0o700))
        .expect("make probe editor executable");

    let spec = EditorSpec::new(&editor_path).with_arg("--probe");
    let session = EditorSession::new(&spec).expect("validated probe editor");
    let carrier = Path::new("/proc/self/fd/9");
    let mut child = session.spawn(carrier).expect("spawn probe editor");
    let status = child.wait().expect("wait for probe editor");
    assert!(status.success(), "probe editor must succeed");

    let observed = fs::read_to_string(session.tmpdir().path().join("observed.txt"))
        .expect("read observed environment");
    let tmp = session.tmpdir().path();
    assert!(observed.contains(&format!("PWD={}", tmp.display())));
    assert!(observed.contains(&format!("TMPDIR={}", tmp.display())));
    assert!(observed.contains(&format!("HOME={}", tmp.display())));
    assert!(
        observed.contains(&format!("ARGS=--probe {}", carrier.display())),
        "editor must receive arguments followed by carrier path: {observed}"
    );
    assert!(
        !observed.contains("CARGO_MANIFEST_DIR="),
        "parent env must be cleared"
    );
    assert!(
        !observed.contains("DISPLAY="),
        "display variables must be cleared"
    );
    assert!(
        !observed.contains("WAYLAND_DISPLAY="),
        "wayland variables must be cleared"
    );
    assert!(!observed.contains("PATH="), "PATH must not be inherited");
}

#[test]
fn placeholder_argument_is_replaced_with_carrier_path() {
    let spec = spec("vim -u NONE {file}");
    let session = EditorSession::new(&spec).expect("validated editor");
    let carrier = Path::new("/proc/self/fd/5");
    let command = session.command_for(carrier);
    let args: Vec<_> = command.get_args().collect();
    assert_eq!(args, ["-u", "NONE", &carrier.display().to_string()]);
}

#[test]
fn wait_for_editor_kills_and_reports_timeout() {
    let child = Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep");
    let mut child = EditorChild::new(child);

    let started = Instant::now();
    let err = wait_for_editor(&mut child, Duration::from_millis(150))
        .expect_err("slow editor must time out");
    assert!(
        matches!(err, EditorError::Core(Error::EditorTimeout)),
        "expected EditorTimeout, got {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timed-out editor must be killed promptly"
    );
}

#[cfg(unix)]
#[test]
fn symlink_to_gui_editor_is_rejected() {
    let probe_dir = EditorTmpdir::new().expect("create probe dir");
    let link = probe_dir.path().join("nano");
    symlink(PathBuf::from("/usr/bin/code"), &link).expect("create symlink to gui editor");

    let spec = EditorSpec::new(&link);
    let err = EditorSession::new(&spec).expect_err("symlink to GUI editor rejected");
    assert!(
        matches!(err, EditorError::GuiEditor(_)),
        "expected GuiEditor for symlink target, got {err:?}"
    );
}
