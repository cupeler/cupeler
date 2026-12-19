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
use serde::Deserialize;

fn collect_all_of_branches<'a>(schema: &'a JSONSchemaProps, out: &mut Vec<&'a JSONSchemaProps>) {
    if schema.type_.as_deref() == Some("null") {
        return;
    }
    out.push(schema);
    if let Some(all_of) = &schema.all_of {
        for sub in all_of {
            collect_all_of_branches(sub, out);
        }
    }
    for union_list in [&schema.any_of, &schema.one_of].into_iter().flatten() {
        let non_null: Vec<&JSONSchemaProps> = union_list
            .iter()
            .filter(|c| c.type_.as_deref() != Some("null"))
            .collect();
        if non_null.len() == 1 {
            collect_all_of_branches(non_null[0], out);
        }
    }
}

fn schema_allows_null(schema: &JSONSchemaProps) -> bool {
    if schema.nullable == Some(true)
        || schema.type_.as_deref() == Some("null")
        || schema.x_kubernetes_preserve_unknown_fields == Some(true)
    {
        return true;
    }
    if let Some(allowed) = &schema.enum_
        && allowed.iter().any(|item| item.0.is_null())
    {
        return true;
    }
    for union_list in [&schema.any_of, &schema.one_of].into_iter().flatten() {
        if union_list.iter().any(schema_allows_null) {
            return true;
        }
    }
    if let Some(all_of) = &schema.all_of
        && !all_of.is_empty()
    {
        return all_of.iter().all(schema_allows_null);
    }
    schema.type_.is_none()
        && schema.enum_.is_none()
        && schema.any_of.is_none()
        && schema.one_of.is_none()
        && schema.properties.is_none()
        && schema.items.is_none()
}

fn json_value_matches_schema_type(val: &serde_json::Value, schema_type: &str) -> bool {
    match schema_type {
        "object" => val.is_object(),
        "array" => val.is_array(),
        "string" => val.is_string(),
        "boolean" => val.is_boolean(),
        "integer" => val.as_i64().is_some() || val.as_u64().is_some(),
        "number" => val.is_number(),
        "null" => val.is_null(),
        _ => true,
    }
}

#[derive(Clone, Copy)]
enum UnionMatchTier {
    /// Match top-level type, enum, required keys, and nested property types/enums.
    Strict,
    /// Match top-level type, enum, and nested property types/enums (ignoring missing `required`).
    RelaxedRequired,
    /// Match top-level type and enum discriminators (ignoring nested property type mismatches).
    DiscriminatorOnly,
    /// Match top-level JSON value kind only.
    TopLevelType,
}

fn value_matches_union_branch(
    val: &serde_json::Value,
    schema: &JSONSchemaProps,
    tier: UnionMatchTier,
) -> bool {
    if val.is_null() {
        return schema_allows_null(schema);
    }
    let mut sub_branches = Vec::new();
    collect_all_of_branches(schema, &mut sub_branches);
    for b in &sub_branches {
        if let Some(t) = b.type_.as_deref()
            && !json_value_matches_schema_type(val, t)
        {
            return false;
        }
        if matches!(tier, UnionMatchTier::TopLevelType) {
            continue;
        }
        if let Some(allowed) = &b.enum_
            && !allowed.is_empty()
            && !allowed.iter().any(|item| &item.0 == val)
        {
            return false;
        }
        if let serde_json::Value::Object(map) = val {
            if matches!(tier, UnionMatchTier::Strict)
                && let Some(required) = &b.required
                && required.iter().any(|k| !map.contains_key(k))
            {
                return false;
            }
            if let Some(props) = &b.properties {
                for (k, prop_val) in map {
                    if let Some(prop_schema) = props.get(k) {
                        if matches!(tier, UnionMatchTier::DiscriminatorOnly) {
                            let mut prop_branches = Vec::new();
                            collect_all_of_branches(prop_schema, &mut prop_branches);
                            if prop_branches.iter().any(|pb| {
                                pb.enum_.as_ref().is_some_and(|allowed| {
                                    !allowed.is_empty()
                                        && !allowed.iter().any(|item| &item.0 == prop_val)
                                })
                            }) {
                                return false;
                            }
                        } else if !value_matches_union_branch(prop_val, prop_schema, tier) {
                            return false;
                        }
                    }
                }
            }
        }
    }
    true
}

fn check_unknown_fields_against_schema(
    val: &serde_json::Value,
    schema: &JSONSchemaProps,
    path: &str,
) -> Result<(), CliError> {
    let mut branches = Vec::new();
    collect_all_of_branches(schema, &mut branches);
    if branches
        .iter()
        .any(|b| b.x_kubernetes_preserve_unknown_fields == Some(true))
    {
        return Ok(());
    }

    // Handle genuine multi-branch anyOf / oneOf unions: filter candidates to
    // type/enum/required-compatible branches before accepting `Ok(())`, so a
    // non-matching primitive or variant branch cannot bypass unknown-field checks.
    for branch in &branches {
        for union_list in [&branch.any_of, &branch.one_of].into_iter().flatten() {
            let non_null: Vec<&JSONSchemaProps> = union_list
                .iter()
                .filter(|c| c.type_.as_deref() != Some("null"))
                .collect();
            if non_null.len() > 1 {
                let mut candidates = Vec::new();
                for tier in [
                    UnionMatchTier::Strict,
                    UnionMatchTier::RelaxedRequired,
                    UnionMatchTier::DiscriminatorOnly,
                    UnionMatchTier::TopLevelType,
                ] {
                    candidates = non_null
                        .iter()
                        .copied()
                        .filter(|c| value_matches_union_branch(val, c, tier))
                        .collect();
                    if !candidates.is_empty() {
                        break;
                    }
                }
                let mut first_err: Option<CliError> = None;
                let mut matched = false;
                for candidate in candidates {
                    match check_unknown_fields_against_schema(val, candidate, path) {
                        Ok(()) => {
                            matched = true;
                            break;
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
                if !matched && let Some(err) = first_err {
                    return Err(err);
                }
            }
        }
    }

    match val {
        serde_json::Value::Object(map) => {
            let has_any_props = branches.iter().any(|b| b.properties.is_some());
            let allows_any_additional = branches.iter().any(|b| {
                matches!(
                    &b.additional_properties,
                    Some(JSONSchemaPropsOrBool::Bool(true))
                )
            });
            let forbid_additional = branches.iter().any(|b| {
                matches!(
                    &b.additional_properties,
                    Some(JSONSchemaPropsOrBool::Bool(false))
                )
            });
            let additional_schemas: Vec<&JSONSchemaProps> = branches
                .iter()
                .filter_map(|b| match &b.additional_properties {
                    Some(JSONSchemaPropsOrBool::Schema(ap)) => Some(ap.as_ref()),
                    _ => None,
                })
                .collect();

            for (k, child) in map {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let matching_prop_schemas: Vec<&JSONSchemaProps> = branches
                    .iter()
                    .filter_map(|b| b.properties.as_ref().and_then(|p| p.get(k)))
                    .collect();

                if !matching_prop_schemas.is_empty() {
                    for prop_schema in matching_prop_schemas {
                        check_unknown_fields_against_schema(child, prop_schema, &child_path)?;
                    }
                } else if !additional_schemas.is_empty() {
                    for ap in &additional_schemas {
                        check_unknown_fields_against_schema(child, ap, &child_path)?;
                    }
                } else if !allows_any_additional && (has_any_props || forbid_additional) {
                    return Err(CliError::Validation(format!(
                        "unknown field `{child_path}`"
                    )));
                }
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for branch in &branches {
                match &branch.items {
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

fn validate_cupel_document(
    raw: serde_yaml_ng::Value,
    root_props: Option<&std::collections::BTreeMap<String, JSONSchemaProps>>,
) -> Result<Cupel, CliError> {
    let map = raw
        .as_mapping()
        .ok_or_else(|| CliError::Validation("Cupel manifest must be a YAML mapping".into()))?;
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
    let raw_json: serde_json::Value =
        serde_yaml_ng::from_value(raw.clone()).map_err(|e| CliError::Validation(e.to_string()))?;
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
    if let Some(root_props) = root_props {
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
    Ok(cupel)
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
            let mut docs = Vec::new();
            for doc in serde_yaml_ng::Deserializer::from_str(&content) {
                let raw = serde_yaml_ng::Value::deserialize(doc)
                    .map_err(|e| CliError::Validation(e.to_string()))?;
                if raw.is_null() {
                    continue;
                }
                docs.push(raw);
            }
            if docs.is_empty() {
                return Err(CliError::Validation(
                    "Cupel manifest must contain at least one YAML document".into(),
                ));
            }
            let crd = Cupel::crd();
            let root_props = crd
                .spec
                .versions
                .first()
                .and_then(|v| v.schema.as_ref())
                .and_then(|s| s.open_api_v3_schema.as_ref())
                .and_then(|root| root.properties.as_ref());

            let doc_count = docs.len();
            let mut validated = Vec::with_capacity(doc_count);
            for (idx, raw) in docs.into_iter().enumerate() {
                let cupel = validate_cupel_document(raw, root_props).map_err(|err| {
                    if doc_count == 1 {
                        err
                    } else {
                        match err {
                            CliError::Validation(msg) => {
                                CliError::Validation(format!("document {}: {msg}", idx + 1))
                            }
                            other => other,
                        }
                    }
                })?;
                validated.push(cupel);
            }
            for cupel in validated {
                let name = cupel.metadata.name.as_deref().unwrap_or("<unnamed>");
                writeln!(
                    out,
                    "valid Cupel {name} targeting {}/{}",
                    cupel.spec.target_ref.kind, cupel.spec.target_ref.name
                )
                .map_err(|e| CliError::Io(e.to_string()))?;
            }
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

    #[test]
    fn check_unknown_fields_merges_multiple_all_of_branches() {
        let mut branch_a_props = std::collections::BTreeMap::new();
        branch_a_props.insert(
            "alpha".to_string(),
            JSONSchemaProps {
                type_: Some("string".to_string()),
                ..Default::default()
            },
        );
        let mut branch_b_props = std::collections::BTreeMap::new();
        branch_b_props.insert(
            "beta".to_string(),
            JSONSchemaProps {
                type_: Some("integer".to_string()),
                ..Default::default()
            },
        );
        let combined = JSONSchemaProps {
            all_of: Some(vec![
                JSONSchemaProps {
                    type_: Some("object".to_string()),
                    properties: Some(branch_a_props),
                    ..Default::default()
                },
                JSONSchemaProps {
                    type_: Some("object".to_string()),
                    properties: Some(branch_b_props),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };

        assert!(
            check_unknown_fields_against_schema(
                &serde_json::json!({"alpha": "ok", "beta": 2}),
                &combined,
                "spec"
            )
            .is_ok()
        );
        let err = check_unknown_fields_against_schema(
            &serde_json::json!({"alpha": "ok", "beta": 2, "gamma": true}),
            &combined,
            "spec",
        )
        .expect_err("field absent from all allOf branches must be rejected");
        assert!(err.to_string().contains("spec.gamma"));
    }

    #[test]
    fn validate_handles_multi_document_yaml_streams() {
        let mut ok_tmp = NamedTempFile::new().expect("tmp");
        write!(
            ok_tmp,
            "---\napiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: first\nspec:\n  targetRef:\n    name: op-a\n---\napiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: second\nspec:\n  targetRef:\n    name: op-b\n---\n"
        )
        .expect("write");
        let ok_path = ok_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &ok_path], &mut out, &mut err), 0);
        let stdout = String::from_utf8(out).expect("utf8");
        assert!(stdout.contains("valid Cupel first targeting Deployment/op-a"));
        assert!(stdout.contains("valid Cupel second targeting Deployment/op-b"));

        let mut bad_tmp = NamedTempFile::new().expect("tmp");
        write!(
            bad_tmp,
            "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: first\nspec:\n  targetRef:\n    name: op-a\n---\napiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: second\nspec:\n  targetRef:\n    name: op-b\n  bogusField: true\n"
        )
        .expect("write");
        let bad_path = bad_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &bad_path], &mut out, &mut err), 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).expect("utf8");
        assert!(stderr.contains("document 2"));
        assert!(stderr.contains("spec.bogusField"));

        let mut doc1_bad_tmp = NamedTempFile::new().expect("tmp");
        write!(
            doc1_bad_tmp,
            "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: first\nspec:\n  targetRef:\n    name: op-a\n  firstDocBogus: true\n---\napiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: second\nspec:\n  targetRef:\n    name: op-b\n"
        )
        .expect("write");
        let doc1_bad_path = doc1_bad_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &doc1_bad_path], &mut out, &mut err), 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).expect("utf8");
        assert!(stderr.contains("document 1:"));
        assert!(stderr.contains("spec.firstDocBogus"));

        let mut empty_tmp = NamedTempFile::new().expect("tmp");
        write!(empty_tmp, "---\n# comment only\n---\n").expect("write");
        let empty_path = empty_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &empty_path], &mut out, &mut err), 2);
        assert!(
            String::from_utf8(err)
                .expect("utf8")
                .contains("at least one YAML document")
        );
    }

    #[test]
    fn check_unknown_fields_filters_union_branches_by_type_required_and_enum() {
        use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::JSON;

        let mut obj_props = std::collections::BTreeMap::new();
        obj_props.insert(
            "host".to_string(),
            JSONSchemaProps {
                type_: Some("string".to_string()),
                ..Default::default()
            },
        );
        let prim_or_obj = JSONSchemaProps {
            any_of: Some(vec![
                JSONSchemaProps {
                    type_: Some("string".to_string()),
                    ..Default::default()
                },
                JSONSchemaProps {
                    type_: Some("object".to_string()),
                    properties: Some(obj_props),
                    required: Some(vec!["host".to_string()]),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        assert!(
            check_unknown_fields_against_schema(
                &serde_json::json!("inline-host"),
                &prim_or_obj,
                "spec.endpoint"
            )
            .is_ok()
        );
        assert!(
            check_unknown_fields_against_schema(
                &serde_json::json!({"host": "example.com"}),
                &prim_or_obj,
                "spec.endpoint"
            )
            .is_ok()
        );
        let err = check_unknown_fields_against_schema(
            &serde_json::json!({"host": "example.com", "bogus": 1}),
            &prim_or_obj,
            "spec.endpoint",
        )
        .expect_err("primitive string union branch must not bypass object unknown-field check");
        assert!(err.to_string().contains("spec.endpoint.bogus"));

        // Two discriminated object variants: mismatched enum/required variant must not mask unknown fields.
        let mut var_a_props = std::collections::BTreeMap::new();
        var_a_props.insert(
            "kind".to_string(),
            JSONSchemaProps {
                type_: Some("string".to_string()),
                enum_: Some(vec![JSON(serde_json::json!("Alpha"))]),
                ..Default::default()
            },
        );
        var_a_props.insert(
            "alphaVal".to_string(),
            JSONSchemaProps {
                type_: Some("string".to_string()),
                ..Default::default()
            },
        );
        let mut var_b_props = std::collections::BTreeMap::new();
        var_b_props.insert(
            "kind".to_string(),
            JSONSchemaProps {
                type_: Some("string".to_string()),
                enum_: Some(vec![JSON(serde_json::json!("Beta"))]),
                ..Default::default()
            },
        );
        let discriminated = JSONSchemaProps {
            one_of: Some(vec![
                JSONSchemaProps {
                    type_: Some("object".to_string()),
                    properties: Some(var_b_props),
                    required: Some(vec!["kind".to_string()]),
                    additional_properties: Some(JSONSchemaPropsOrBool::Bool(true)),
                    ..Default::default()
                },
                JSONSchemaProps {
                    type_: Some("object".to_string()),
                    properties: Some(var_a_props),
                    required: Some(vec!["kind".to_string(), "alphaVal".to_string()]),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        let err = check_unknown_fields_against_schema(
            &serde_json::json!({"kind": "Alpha", "alphaVal": "ok", "typo": 2}),
            &discriminated,
            "spec.rule",
        )
        .expect_err("Beta branch with additionalProperties=true must not accept Alpha variant");
        assert!(err.to_string().contains("spec.rule.typo"));

        // Wrong property type alongside an unknown field must still reject the unknown field
        // via DiscriminatorOnly / TopLevelType fallback instead of returning Ok(()).
        let err = check_unknown_fields_against_schema(
            &serde_json::json!({"kind": "Alpha", "alphaVal": 999, "typo": 2}),
            &discriminated,
            "spec.rule",
        )
        .expect_err("bad property type alongside unknown field must still report unknown field");
        assert!(err.to_string().contains("spec.rule.typo"));

        // Explicit `null` on nullable optional properties (`nullable: true` or `anyOf: [..., null]`)
        // must remain matched to the owning union variant.
        let mut nullable_props = std::collections::BTreeMap::new();
        nullable_props.insert(
            "optFlag".to_string(),
            JSONSchemaProps {
                type_: Some("string".to_string()),
                nullable: Some(true),
                ..Default::default()
            },
        );
        nullable_props.insert(
            "optUnion".to_string(),
            JSONSchemaProps {
                any_of: Some(vec![
                    JSONSchemaProps {
                        type_: Some("string".to_string()),
                        ..Default::default()
                    },
                    JSONSchemaProps {
                        type_: Some("null".to_string()),
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            },
        );
        let nullable_union = JSONSchemaProps {
            one_of: Some(vec![
                JSONSchemaProps {
                    type_: Some("string".to_string()),
                    ..Default::default()
                },
                JSONSchemaProps {
                    type_: Some("object".to_string()),
                    properties: Some(nullable_props),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        assert!(
            check_unknown_fields_against_schema(
                &serde_json::json!({"optFlag": null, "optUnion": null}),
                &nullable_union,
                "spec.cfg"
            )
            .is_ok()
        );
        let err = check_unknown_fields_against_schema(
            &serde_json::json!({"optFlag": null, "optUnion": null, "extra": 1}),
            &nullable_union,
            "spec.cfg",
        )
        .expect_err("explicit null on nullable properties must still reject unknown sibling key");
        assert!(err.to_string().contains("spec.cfg.extra"));
    }
}
