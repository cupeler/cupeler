//! Command-line interface for `cupeler`.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use cupeler_types::Cupel;
use kube::CustomResourceExt;

/// Parsed CLI subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Emit the `Cupel` (`cupeler.org/v1alpha1`) CustomResourceDefinition YAML.
    Crd,
    /// Parse and validate a `Cupel` YAML manifest file.
    Validate {
        /// Path to the YAML file.
        file: PathBuf,
    },
    /// Print crate version information.
    Version,
    /// Print CLI usage help.
    Help,
}

/// Errors produced by CLI parsing or execution.
#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    /// Invalid or incomplete command-line arguments.
    Usage(String),
    /// Failed to read input file.
    Io(String),
    /// Invalid `Cupel` manifest YAML.
    Validation(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "usage error: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
            Self::Validation(msg) => write!(f, "validation error: {msg}"),
        }
    }
}

impl std::error::Error for CliError {}

const HELP_TEXT: &str = "\
cupeler — clean-start reconciliation oracle for Kubernetes operators

USAGE:
    cupeler <COMMAND>

COMMANDS:
    crd              Print the cupeler.org/v1alpha1 Cupel CRD YAML
    validate <FILE>  Validate a Cupel manifest file
    version          Print version information
    help             Print this help message
";

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    match items.as_slice() {
        [] => Ok(Command::Help),
        [cmd] if cmd == "help" || cmd == "--help" || cmd == "-h" => Ok(Command::Help),
        [cmd] if cmd == "crd" => Ok(Command::Crd),
        [cmd] if cmd == "version" || cmd == "--version" || cmd == "-V" => Ok(Command::Version),
        [cmd, file] if cmd == "validate" => Ok(Command::Validate {
            file: PathBuf::from(file),
        }),
        [cmd] if cmd == "validate" => Err(CliError::Usage(
            "`validate` requires a <FILE> argument".into(),
        )),
        other => Err(CliError::Usage(format!(
            "unrecognized arguments: {}",
            other.join(" ")
        ))),
    }
}

/// Executes a parsed [`Command`], writing output to `out`.
pub fn execute(cmd: Command, out: &mut impl Write) -> Result<(), CliError> {
    match cmd {
        Command::Crd => {
            let yaml = serde_yaml_ng::to_string(&Cupel::crd())
                .map_err(|e| CliError::Validation(e.to_string()))?;
            out.write_all(yaml.as_bytes())
                .map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
        Command::Validate { file } => {
            let content = fs::read_to_string(&file).map_err(|e| CliError::Io(e.to_string()))?;
            let cupel: Cupel = serde_yaml_ng::from_str(&content)
                .map_err(|e| CliError::Validation(e.to_string()))?;
            let name = cupel.metadata.name.as_deref().unwrap_or("<unnamed>");
            writeln!(
                out,
                "valid Cupel {name} targeting {}/{}",
                cupel.spec.target_ref.kind, cupel.spec.target_ref.name
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
        Command::Version => {
            writeln!(out, "cupeler {}", env!("CARGO_PKG_VERSION"))
                .map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
        Command::Help => {
            out.write_all(HELP_TEXT.as_bytes())
                .map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
    }
}

/// Parses and runs the CLI, returning a process exit code.
pub fn run_cli<I, S>(args: I, out: &mut impl Write, err: &mut impl Write) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    match parse_args(args).and_then(|cmd| execute(cmd, out)) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn parses_known_subcommands_and_rejects_bad_usage() {
        assert_eq!(parse_args::<_, &str>([]), Ok(Command::Help));
        assert_eq!(parse_args(["--help"]), Ok(Command::Help));
        assert_eq!(parse_args(["crd"]), Ok(Command::Crd));
        assert_eq!(parse_args(["--version"]), Ok(Command::Version));
        assert_eq!(
            parse_args(["validate", "foo.yaml"]),
            Ok(Command::Validate {
                file: PathBuf::from("foo.yaml")
            })
        );
        assert!(matches!(parse_args(["validate"]), Err(CliError::Usage(_))));
        assert!(matches!(parse_args(["unknown"]), Err(CliError::Usage(_))));
    }

    #[test]
    fn executes_crd_version_help_and_validate() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["crd"], &mut out, &mut err), 0);
        let crd_yaml = String::from_utf8(out).expect("utf8");
        assert!(crd_yaml.contains("cupels.cupeler.org"));

        let mut out = Vec::new();
        assert_eq!(run_cli(["version"], &mut out, &mut err), 0);
        assert!(String::from_utf8(out).expect("utf8").contains("cupeler"));

        let mut out = Vec::new();
        assert_eq!(run_cli(["help"], &mut out, &mut err), 0);
        assert!(String::from_utf8(out).expect("utf8").contains("USAGE:"));

        let mut tmp = NamedTempFile::new().expect("tmp");
        writeln!(
            tmp,
            "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: demo\nspec:\n  targetRef:\n    name: op"
        )
        .expect("write");

        let mut out = Vec::new();
        let path_str = tmp.path().to_str().expect("path").to_string();
        assert_eq!(run_cli(["validate", &path_str], &mut out, &mut err), 0);
        assert!(
            String::from_utf8(out)
                .expect("utf8")
                .contains("valid Cupel demo targeting Deployment/op")
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli(["validate", "/nonexistent/cupel.yaml"], &mut out, &mut err),
            2
        );
        assert!(String::from_utf8(err).expect("utf8").contains("io error"));

        let mut bad_tmp = NamedTempFile::new().expect("tmp");
        writeln!(bad_tmp, "not: [valid").expect("write");
        let bad_path = bad_tmp.path().to_str().expect("path").to_string();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &bad_path], &mut out, &mut err), 2);
        assert!(
            String::from_utf8(err)
                .expect("utf8")
                .contains("validation error")
        );

        let mut err = Vec::new();
        assert_eq!(run_cli(["validate"], &mut out, &mut err), 2);
        assert!(
            String::from_utf8(err)
                .expect("utf8")
                .contains("usage error")
        );
    }
}
