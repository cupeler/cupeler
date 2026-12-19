//! Command-line interface for `cupeler`.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use cupeler_types::Cupel;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::{
    JSONSchemaProps, JSONSchemaPropsOrArray, JSONSchemaPropsOrBool,
};
use kube::CustomResourceExt;

fn effective_schema(schema: &JSONSchemaProps) -> &JSONSchemaProps {
    if schema.properties.is_some()
        || schema.additional_properties.is_some()
        || schema.items.is_some()
    {
        return schema;
    }
    for list in [&schema.all_of, &schema.any_of, &schema.one_of]
        .into_iter()
        .flatten()
    {
        for candidate in list {
            if candidate.type_.as_deref() != Some("null")
                && (candidate.properties.is_some()
                    || candidate.additional_properties.is_some()
                    || candidate.items.is_some()
                    || candidate.all_of.is_some()
                    || candidate.any_of.is_some()
                    || candidate.one_of.is_some())
            {
                return effective_schema(candidate);
            }
        }
    }
    schema
}

fn check_unknown_fields_against_schema(
    val: &serde_json::Value,
    schema: &JSONSchemaProps,
    path: &str,
) -> Result<(), CliError> {
    if schema.x_kubernetes_preserve_unknown_fields == Some(true) {
        return Ok(());
    }
    let eff = effective_schema(schema);
    if eff.x_kubernetes_preserve_unknown_fields == Some(true) {
        return Ok(());
    }
    match val {
        serde_json::Value::Object(map) => {
            if let Some(props) = &eff.properties {
                for (k, child) in map {
                    let child_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    if let Some(prop_schema) = props.get(k) {
                        check_unknown_fields_against_schema(child, prop_schema, &child_path)?;
                    } else if let Some(JSONSchemaPropsOrBool::Schema(ap)) =
                        &eff.additional_properties
                    {
                        check_unknown_fields_against_schema(child, ap, &child_path)?;
                    } else if matches!(
                        &eff.additional_properties,
                        None | Some(JSONSchemaPropsOrBool::Bool(false))
                    ) {
                        return Err(CliError::Validation(format!(
                            "unknown field `{child_path}`"
                        )));
                    }
                }
            } else if let Some(JSONSchemaPropsOrBool::Schema(ap)) = &eff.additional_properties {
                for (k, child) in map {
                    let child_path = format!("{path}.{k}");
                    check_unknown_fields_against_schema(child, ap, &child_path)?;
                }
            } else if matches!(
                &eff.additional_properties,
                Some(JSONSchemaPropsOrBool::Bool(false))
            ) && let Some((k, _)) = map.iter().next()
            {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                return Err(CliError::Validation(format!(
                    "unknown field `{child_path}`"
                )));
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            match &eff.items {
                Some(JSONSchemaPropsOrArray::Schema(item_schema)) => {
                    for (idx, item) in items.iter().enumerate() {
                        check_unknown_fields_against_schema(
                            item,
                            item_schema,
                            &format!("{path}[{idx}]"),
                        )?;
                    }
                }
                Some(JSONSchemaPropsOrArray::Schemas(schemas)) => {
                    for (idx, item) in items.iter().enumerate() {
                        if let Some(item_schema) = schemas.get(idx) {
                            check_unknown_fields_against_schema(
                                item,
                                item_schema,
                                &format!("{path}[{idx}]"),
                            )?;
                        }
                    }
                }
                None => {}
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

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
            let raw: serde_yaml_ng::Value = serde_yaml_ng::from_str(&content)
                .map_err(|e| CliError::Validation(e.to_string()))?;
            let map = raw.as_mapping().ok_or_else(|| {
                CliError::Validation("Cupel manifest must be a YAML mapping".into())
            })?;
            for key in map.keys() {
                let Some(k) = key.as_str() else {
                    return Err(CliError::Validation("non-string top-level key".into()));
                };
                if !matches!(k, "apiVersion" | "kind" | "metadata" | "spec" | "status") {
                    return Err(CliError::Validation(format!(
                        "unknown top-level field `{k}`"
                    )));
                }
            }
            if raw.get("apiVersion").and_then(|v| v.as_str()) != Some("cupeler.org/v1alpha1") {
                return Err(CliError::Validation(
                    "apiVersion must be `cupeler.org/v1alpha1`".into(),
                ));
            }
            if raw.get("kind").and_then(|v| v.as_str()) != Some("Cupel") {
                return Err(CliError::Validation("kind must be `Cupel`".into()));
            }
            let raw_json: serde_json::Value = serde_yaml_ng::from_value(raw.clone())
                .map_err(|e| CliError::Validation(e.to_string()))?;
            if let Some(meta_val) = raw_json.get("metadata") {
                let Some(meta_obj) = meta_val.as_object() else {
                    return Err(CliError::Validation(
                        "`metadata` must be a YAML mapping".into(),
                    ));
                };
                for k in meta_obj.keys() {
                    if !matches!(
                        k.as_str(),
                        "annotations"
                            | "creationTimestamp"
                            | "deletionGracePeriodSeconds"
                            | "deletionTimestamp"
                            | "finalizers"
                            | "generateName"
                            | "generation"
                            | "labels"
                            | "managedFields"
                            | "name"
                            | "namespace"
                            | "ownerReferences"
                            | "resourceVersion"
                            | "selfLink"
                            | "uid"
                    ) {
                        return Err(CliError::Validation(format!(
                            "unknown field `metadata.{k}`"
                        )));
                    }
                }
            }
            let crd = Cupel::crd();
            if let Some(root_schema) = crd
                .spec
                .versions
                .first()
                .and_then(|v| v.schema.as_ref())
                .and_then(|s| s.open_api_v3_schema.as_ref())
                && let Some(root_props) = &root_schema.properties
            {
                for section in ["spec", "status"] {
                    if let (Some(section_val), Some(section_schema)) =
                        (raw_json.get(section), root_props.get(section))
                    {
                        check_unknown_fields_against_schema(section_val, section_schema, section)?;
                    }
                }
            }
            let cupel: Cupel =
                serde_yaml_ng::from_value(raw).map_err(|e| CliError::Validation(e.to_string()))?;
            cupel
                .validate()
                .map_err(|errs| CliError::Validation(errs.join("; ")))?;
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

    #[test]
    fn validate_rejects_unknown_fields_and_semantic_errors() {
        let invalid_cases = [
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  statusStrips: []\n",
                "unknown field",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  remediation:\n    cooldownSeconds: 5\n",
                "spec.remediation.cooldownSeconds",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  statusStrip:\n    - kind: WholeStatus\n      gvr:\n        version: v1\n        resource: services\n      bogus: 1\n",
                "spec.statusStrip[0].bogus",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  statusStrip:\n    - kind: SharedSliceByField\n      gvr:\n        group: \"\"\n        version: v1\n        resource: services\n      slicePath: [\"spec\", \"ports\"]\n      field: name\n      value: http\n",
                "must start with `status`",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  statusStrip:\n    - kind: SharedSliceByField\n      gvr:\n        group: \"\"\n        version: v1\n        resource: services\n      slicePath: [\"status\", \"ports\"]\n",
                "field",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\n  namespace: tenant\nspec:\n  targetRef:\n    kind: StatefulSet\n    name: op\n    namespace: kube-system\n  prodQuietPeriodSeconds: 0\n",
                "Deployment",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\n  namesapce: tenant\nspec:\n  targetRef:\n    name: op\n    namespace: kube-system\n",
                "metadata.namesapce",
            ),
        ];

        for (yaml, needle) in invalid_cases {
            let mut tmp = NamedTempFile::new().expect("tmp");
            write!(tmp, "{yaml}").expect("write");
            let mut out = Vec::new();
            let mut err = Vec::new();
            let path = tmp.path().to_str().expect("path").to_string();
            assert_eq!(run_cli(["validate", &path], &mut out, &mut err), 2);
            let msg = String::from_utf8(err).expect("utf8");
            assert!(
                msg.contains(needle),
                "expected `{needle}` in validation error `{msg}`"
            );
        }
    }

    #[test]
    fn check_unknown_fields_rejects_additional_properties_false() {
        let mut props = std::collections::BTreeMap::new();
        props.insert(
            "known".to_string(),
            JSONSchemaProps {
                type_: Some("string".to_string()),
                ..Default::default()
            },
        );
        let strict_with_props = JSONSchemaProps {
            type_: Some("object".to_string()),
            properties: Some(props),
            additional_properties: Some(JSONSchemaPropsOrBool::Bool(false)),
            ..Default::default()
        };
        assert!(
            check_unknown_fields_against_schema(
                &serde_json::json!({"known": "ok"}),
                &strict_with_props,
                "spec"
            )
            .is_ok()
        );
        let err = check_unknown_fields_against_schema(
            &serde_json::json!({"known": "ok", "extra": 1}),
            &strict_with_props,
            "spec",
        )
        .expect_err("additionalProperties: false must reject unknown field");
        assert!(err.to_string().contains("spec.extra"));

        let strict_empty_object = JSONSchemaProps {
            type_: Some("object".to_string()),
            additional_properties: Some(JSONSchemaPropsOrBool::Bool(false)),
            ..Default::default()
        };
        let err = check_unknown_fields_against_schema(
            &serde_json::json!({"unexpected": true}),
            &strict_empty_object,
            "spec",
        )
        .expect_err("additionalProperties: false without properties must reject keys");
        assert!(err.to_string().contains("spec.unexpected"));
    }
}
