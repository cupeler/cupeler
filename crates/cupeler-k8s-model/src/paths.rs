//! JSON and `FieldsV1` path traversal, ignore-path parsing, matching, and pruning.

use serde_json::Value;

use crate::types::{FieldPathSegment, GvrSelector, IgnorePathRule};

/// Walks `path` inside a JSON [`Value`], returning the target reference if present.
#[must_use]
pub fn get_path<'a>(v: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path {
        cur = cur.get(seg.as_str())?;
    }
    Some(cur)
}

/// Walks a `FieldsV1` path supporting object fields, keyed list elements
/// (`k:{...}`), and set-list scalar values (`v:...`).
#[must_use]
pub fn get_managed_path<'a>(v: &'a Value, path: &[FieldPathSegment]) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path {
        match seg {
            FieldPathSegment::Field(name) => {
                cur = cur.get(name.as_str())?;
            }
            FieldPathSegment::ListKey(keys) => {
                let arr = cur.as_array()?;
                cur = arr
                    .iter()
                    .find(|item| FieldPathSegment::matches_list_item(keys, item))?;
            }
            FieldPathSegment::SetValue(scalar) => {
                let arr = cur.as_array()?;
                cur = arr.iter().find(|item| scalar.matches_json(item))?;
            }
        }
    }
    Some(cur)
}

/// Parses an [`IgnorePathRule::path`] entry into [`FieldPathSegment`]s,
/// supporting `k:{...}` associative list selectors and `v:...` set-value selectors
/// as well as field names (with or without an `f:` prefix).
///
/// Returns `None` for empty paths or malformed `k:`/`v:` selectors so callers fail
/// closed rather than ignoring unintended sibling items.
#[must_use]
pub fn parse_ignore_path(raw_path: &[String]) -> Option<Vec<FieldPathSegment>> {
    if raw_path.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(raw_path.len());
    for seg in raw_path {
        if seg.starts_with("k:") {
            let parsed = FieldPathSegment::parse_fields_v1_key(seg)?;
            if !matches!(parsed, FieldPathSegment::ListKey(_)) {
                return None;
            }
            out.push(parsed);
        } else if seg.starts_with("v:") {
            let parsed = FieldPathSegment::parse_fields_v1_key(seg)?;
            if !matches!(parsed, FieldPathSegment::SetValue(_)) {
                return None;
            }
            out.push(parsed);
        } else if let Some(name) = seg.strip_prefix("f:") {
            out.push(FieldPathSegment::Field(name.to_string()));
        } else {
            out.push(FieldPathSegment::Field(seg.clone()));
        }
    }
    Some(out)
}

/// Removes `steps` from `v`, traversing associative lists either across all
/// elements (when a [`FieldPathSegment::Field`] hits a JSON array), by matching
/// a [`FieldPathSegment::ListKey`] (`k:{...}`) selector, or by matching a
/// [`FieldPathSegment::SetValue`] (`v:...`) scalar element.
pub fn remove_ignored_path(v: &mut Value, steps: &[FieldPathSegment]) {
    let Some((first, rest)) = steps.split_first() else {
        return;
    };
    match (v, first) {
        (Value::Object(map), FieldPathSegment::Field(name)) => {
            if rest.is_empty() {
                map.remove(name.as_str());
            } else if let Some(next) = map.get_mut(name.as_str()) {
                remove_ignored_path(next, rest);
            }
        }
        (Value::Array(arr), FieldPathSegment::Field(_)) => {
            for item in arr.iter_mut() {
                remove_ignored_path(item, steps);
            }
        }
        (Value::Array(arr), FieldPathSegment::ListKey(keys)) => {
            if rest.is_empty() {
                arr.retain(|item| !FieldPathSegment::matches_list_item(keys, item));
            } else {
                for item in arr.iter_mut() {
                    if FieldPathSegment::matches_list_item(keys, item) {
                        remove_ignored_path(item, rest);
                    }
                }
            }
        }
        (Value::Array(arr), FieldPathSegment::SetValue(scalar)) if rest.is_empty() => {
            arr.retain(|item| !scalar.matches_json(item));
        }
        _ => {}
    }
}

/// Matches a `FieldsV1` `path` against a parsed `ignore_steps` rule using the
/// exact same list semantics as [`remove_ignored_path`].
///
/// Returns:
/// - `Some(&[])` when `ignore_steps` covers all of `path` (whole path ignored),
/// - `Some(rem)` when `ignore_steps` ignores a nested subtree inside `path`, or
/// - `None` when `ignore_steps` does not match `path`.
#[must_use]
pub fn match_ignore_path<'a>(
    path: &[FieldPathSegment],
    ignore_steps: &'a [FieldPathSegment],
) -> Option<&'a [FieldPathSegment]> {
    if ignore_steps.is_empty() {
        return Some(&[]);
    }
    if path.is_empty() {
        return Some(ignore_steps);
    }
    match (&path[0], &ignore_steps[0]) {
        (FieldPathSegment::Field(a), FieldPathSegment::Field(b)) if a == b => {
            match_ignore_path(&path[1..], &ignore_steps[1..])
        }
        (FieldPathSegment::ListKey(_), FieldPathSegment::Field(_)) => {
            match_ignore_path(&path[1..], ignore_steps)
        }
        (FieldPathSegment::ListKey(a), FieldPathSegment::ListKey(b))
            if b.iter().all(|(k, val)| a.get(k) == Some(val)) =>
        {
            match_ignore_path(&path[1..], &ignore_steps[1..])
        }
        (FieldPathSegment::SetValue(a), FieldPathSegment::SetValue(b)) if a == b => {
            match_ignore_path(&path[1..], &ignore_steps[1..])
        }
        _ => None,
    }
}

/// Pre-parsed [`IgnorePathRule`] reused across canonicalization and diff passes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedIgnorePathRule {
    /// Optional GVR scope (`None` matches every resource).
    pub gvr: Option<GvrSelector>,
    /// Pre-parsed path steps (`Field`, `ListKey`, and `SetValue` segments).
    pub steps: Vec<FieldPathSegment>,
}

impl ParsedIgnorePathRule {
    /// Returns `true` if this rule applies to `gvr`.
    #[must_use]
    pub fn applies_to(&self, gvr: &GvrSelector) -> bool {
        self.gvr.as_ref().is_none_or(|g| g == gvr)
    }
}

/// Pre-parses valid [`IgnorePathRule`] entries once per pass, dropping empty
/// paths or malformed `k:`/`v:` selectors.
#[must_use]
pub fn parse_ignore_rules(rules: &[IgnorePathRule]) -> Vec<ParsedIgnorePathRule> {
    rules
        .iter()
        .filter_map(|rule| {
            parse_ignore_path(&rule.path).map(|steps| ParsedIgnorePathRule {
                gvr: rule.gvr.clone(),
                steps,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ListKeyScalar;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn get_path_and_get_managed_path_traverse_objects_and_lists() {
        let doc = json!({
            "metadata": {
                "finalizers": ["a.io/one", "b.io/two"]
            },
            "spec": {
                "containers": [
                    {"name": "app", "image": "app:v1"},
                    {"name": "sidecar", "image": "sidecar:v2"}
                ]
            }
        });

        assert_eq!(
            get_path(&doc, &["spec".into(), "containers".into()]),
            Some(&doc["spec"]["containers"])
        );
        assert_eq!(get_path(&doc, &["spec".into(), "missing".into()]), None);

        let image_path = parse_ignore_path(&[
            "f:spec".into(),
            "f:containers".into(),
            r#"k:{"name":"sidecar"}"#.into(),
            "image".into(),
        ])
        .expect("parse path");
        assert_eq!(
            get_managed_path(&doc, &image_path),
            Some(&json!("sidecar:v2"))
        );

        let fin_path = parse_ignore_path(&[
            "metadata".into(),
            "finalizers".into(),
            r#"v:"b.io/two""#.into(),
        ])
        .expect("parse set path");
        assert_eq!(get_managed_path(&doc, &fin_path), Some(&json!("b.io/two")));
    }

    #[test]
    fn parse_ignore_path_rejects_empty_and_malformed_selectors() {
        assert_eq!(parse_ignore_path(&[]), None);
        assert_eq!(parse_ignore_path(&["k:{}".into()]), None);
        assert_eq!(parse_ignore_path(&["k:not-json".into()]), None);
        assert_eq!(parse_ignore_path(&["v:{}".into()]), None);
    }

    #[test]
    fn remove_and_match_ignore_path_handle_wildcards_keys_and_sets() {
        let mut doc = json!({
            "metadata": {"finalizers": ["keep.io/a", "drop.io/b"]},
            "spec": {
                "containers": [
                    {"name": "app", "image": "app:v1"},
                    {"name": "sidecar", "image": "sidecar:v2"}
                ]
            }
        });

        let sidecar_img = parse_ignore_path(&[
            "spec".into(),
            "containers".into(),
            r#"k:{"name":"sidecar"}"#.into(),
            "image".into(),
        ])
        .expect("sidecar img");
        remove_ignored_path(&mut doc, &sidecar_img);
        assert_eq!(doc["spec"]["containers"][0]["image"], json!("app:v1"));
        assert!(doc["spec"]["containers"][1].get("image").is_none());

        let wildcard_img =
            parse_ignore_path(&["spec".into(), "containers".into(), "image".into()]).expect("wild");
        remove_ignored_path(&mut doc, &wildcard_img);
        assert!(doc["spec"]["containers"][0].get("image").is_none());

        let drop_fin = parse_ignore_path(&[
            "metadata".into(),
            "finalizers".into(),
            r#"v:"drop.io/b""#.into(),
        ])
        .expect("drop fin");
        remove_ignored_path(&mut doc, &drop_fin);
        assert_eq!(doc["metadata"]["finalizers"], json!(["keep.io/a"]));

        let drop_item = parse_ignore_path(&[
            "spec".into(),
            "containers".into(),
            r#"k:{"name":"sidecar"}"#.into(),
        ])
        .expect("drop item");
        remove_ignored_path(&mut doc, &drop_item);
        assert_eq!(doc["spec"]["containers"].as_array().map(Vec::len), Some(1));

        // match_ignore_path checks
        let concrete_sidecar = vec![
            FieldPathSegment::field("spec"),
            FieldPathSegment::field("containers"),
            FieldPathSegment::ListKey(BTreeMap::from([
                ("name".into(), ListKeyScalar::String("sidecar".into())),
                ("port".into(), ListKeyScalar::Int(80)),
            ])),
            FieldPathSegment::field("image"),
        ];
        assert_eq!(
            match_ignore_path(&concrete_sidecar, &sidecar_img),
            Some(&[][..])
        );
        assert_eq!(
            match_ignore_path(&concrete_sidecar, &wildcard_img),
            Some(&[][..])
        );
        assert_eq!(
            match_ignore_path(&concrete_sidecar[..2], &wildcard_img),
            Some(&wildcard_img[2..])
        );
        assert_eq!(match_ignore_path(&concrete_sidecar, &drop_fin), None);
        assert_eq!(match_ignore_path(&drop_fin, &drop_fin), Some(&[][..]));
    }

    #[test]
    fn parse_ignore_rules_filters_invalid_and_checks_gvr_scope() {
        let pod_gvr = GvrSelector::core("v1", "pods");
        let svc_gvr = GvrSelector::core("v1", "services");
        let parsed = parse_ignore_rules(&[
            IgnorePathRule {
                gvr: Some(pod_gvr.clone()),
                path: vec!["spec".into(), "nodeName".into()],
            },
            IgnorePathRule {
                gvr: None,
                path: vec!["metadata".into(), "annotations".into(), "x".into()],
            },
            IgnorePathRule {
                gvr: None,
                path: vec![],
            },
        ]);
        assert_eq!(parsed.len(), 2);
        assert!(parsed[0].applies_to(&pod_gvr));
        assert!(!parsed[0].applies_to(&svc_gvr));
        assert!(parsed[1].applies_to(&svc_gvr));
    }
}
