use clap::{Parser, Subcommand};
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
    /// Edit an encrypted file using an external editor.
    Edit,
    /// Rotate the root key across a keystore.
    RotateRootKey,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let capabilities = PlatformCapabilities::system();
    dispatch(cli, &capabilities)
}

fn dispatch(cli: Cli, _capabilities: &PlatformCapabilities) -> ExitCode {
    match cli.command {
        Command::Edit | Command::RotateRootKey => {
            eprintln!("subcommand not implemented yet");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn version_output_is_exact() {
        let err = Cli::try_parse_from(["sealedit", "--version"]).expect_err("version exits early");
        assert_eq!(err.kind(), ErrorKind::DisplayVersion);
        assert_eq!(err.to_string().trim(), "sealedit 0.0.1");
    }

    #[test]
    fn help_lists_subcommands() {
        let err = Cli::try_parse_from(["sealedit", "--help"]).expect_err("help exits early");
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
        let help = err.to_string();
        assert!(help.contains("edit"));
        assert!(help.contains("rotate-root-key"));
    }

    #[test]
    fn parses_subcommands() {
        let cli = Cli::try_parse_from(["sealedit", "edit"]).expect("edit parses");
        assert!(matches!(cli.command, Command::Edit));
        let cli = Cli::try_parse_from(["sealedit", "rotate-root-key"]).expect("rotation parses");
        assert!(matches!(cli.command, Command::RotateRootKey));
    }

    #[test]
    fn rejects_unknown_subcommand() {
        let err = Cli::try_parse_from(["sealedit", "unknown"]).expect_err("unknown rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
    }
}
