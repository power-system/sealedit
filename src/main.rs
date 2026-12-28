use clap::{Parser, Subcommand};
use sealedit::edit::{self, EditArgs};
use sealedit::init::{self, InitArgs};
use sealedit::reset_slot;
use sealedit_platform::PlatformCapabilities;
use std::process::ExitCode;

/// Transparent file encryption with external editor integration.
#[derive(Debug, Parser)]
#[command(name = "sealedit", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize a sealedit config directory with a keystore and config file.
    Init(InitArgs),
    /// Edit an encrypted file using an external editor.
    Edit(EditArgs),
    /// Reset one keystore slot with a new password, keeping the root key.
    ResetSlot,
    // TODO: restore `RotateRootKey` once the resumable rotation journal and
    // CLI flow land (T14/T15 in docs/TASK_PLAN.md).
    // /// Rotate the root key across a keystore.
    // RotateRootKey,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let capabilities = PlatformCapabilities::system();
    dispatch(cli, &capabilities)
}

fn dispatch(cli: Cli, capabilities: &PlatformCapabilities) -> ExitCode {
    match cli.command {
        Command::Init(args) => match init::run(args, capabilities) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("init failed: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Edit(args) => match edit::run(args, capabilities) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("edit failed: {err}");
                ExitCode::FAILURE
            }
        },
        Command::ResetSlot => match reset_slot::run(capabilities) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("reset-slot failed: {err}");
                ExitCode::FAILURE
            }
        },
        // TODO: re-enable root key rotation with `--estimate`, `--dry-run`
        // and journal resume support (T15).
        // Command::RotateRootKey => {
        //     eprintln!("subcommand not implemented yet");
        //     ExitCode::FAILURE
        // }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;
    use std::path::Path;

    #[test]
    fn version_output_is_exact() {
        let err = Cli::try_parse_from(["sealedit", "--version"]).expect_err("version exits early");
        assert_eq!(err.kind(), ErrorKind::DisplayVersion);
        assert_eq!(err.to_string().trim(), "sealedit 0.1.2");
    }

    #[test]
    fn help_lists_subcommands() {
        let err = Cli::try_parse_from(["sealedit", "--help"]).expect_err("help exits early");
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
        let help = err.to_string();
        assert!(help.contains("edit"));
        assert!(help.contains("init"));
        assert!(help.contains("reset-slot"));
        // TODO: restore this assertion when `RotateRootKey` is re-enabled.
        // assert!(help.contains("rotate-root-key"));
    }

    #[test]
    fn parses_subcommands() {
        let cli = Cli::try_parse_from(["sealedit", "init"]).expect("init parses");
        assert!(matches!(cli.command, Command::Init(ref args) if args.dir.is_none()));
        let cli = Cli::try_parse_from(["sealedit", "init", "/tmp/sealedit"])
            .expect("init with dir parses");
        assert!(
            matches!(cli.command, Command::Init(ref args) if args.dir.as_deref() == Some(Path::new("/tmp/sealedit")))
        );
        let cli = Cli::try_parse_from(["sealedit", "edit", "secret.sedit"]).expect("edit parses");
        assert!(matches!(cli.command, Command::Edit(_)));
        let cli = Cli::try_parse_from(["sealedit", "reset-slot"]).expect("reset-slot parses");
        assert!(matches!(cli.command, Command::ResetSlot));
        // TODO: restore these assertions when `RotateRootKey` is re-enabled.
        // let cli = Cli::try_parse_from(["sealedit", "rotate-root-key"]).expect("rotation parses");
        // assert!(matches!(cli.command, Command::RotateRootKey));
    }

    #[test]
    fn rejects_unknown_subcommand() {
        let err = Cli::try_parse_from(["sealedit", "unknown"]).expect_err("unknown rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn parses_edit_with_file_and_optional_editor() {
        let cli = Cli::try_parse_from(["sealedit", "edit", "secret.sedit"]).expect("edit parses");
        assert!(
            matches!(cli.command, Command::Edit(ref args) if args.editor.is_none()
                && args.file == Path::new("secret.sedit"))
        );
        let cli = Cli::try_parse_from(["sealedit", "edit", "secret.sedit", "--editor", "nano"])
            .expect("edit with editor parses");
        assert!(
            matches!(cli.command, Command::Edit(ref args) if args.editor.as_deref() == Some("nano"))
        );
    }

    #[test]
    fn cli_rejects_removed_edit_flags() {
        for flag in ["--keystore", "--password-file"] {
            let err = Cli::try_parse_from(["sealedit", "edit", "secret.sedit", flag, "value"])
                .expect_err("removed flag must be rejected");
            assert_eq!(err.kind(), ErrorKind::UnknownArgument, "flag {flag}");
        }
    }
}
