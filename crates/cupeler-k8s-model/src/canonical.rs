//! Volatile-field canonicalization and exact revision/managedFields comparison.

use serde_json::{Map, Value};

use crate::paths::{ParsedIgnorePathRule, remove_ignored_path};
use crate::types::GvrSelector;

const METADATA_VOLATILE_KEYS: &[&str] = &["resourceVersion", "managedFields", "selfLink"];
const GENERATED_IDENTITY_KEYS: &[&str] = &["uid", "creationTimestamp", "generation"];
const DEFAULT_STATUS_TIMESTAMP_KEYS: &[&str] = &[
    "lastTransitionTime",
    "lastUpdateTime",
    "lastHeartbeatTime",
    "lastProbeTime",
];

/// Options controlling [`canonicalize_value`] and [`canonicalize_value_for_gvr`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CanonicalizeOptions {
    /// Also strip top-level `metadata.{uid, creationTimestamp, generation}`.
    pub strip_generated_identity: bool,
    /// Additional volatile keys stripped anywhere inside `.status`.
    pub extra_status_keys: Vec<String>,
    /// Pre-parsed ignore-path rules applied before volatile-field stripping.
    pub ignore_rules: Vec<ParsedIgnorePathRule>,
}

fn canonicalize_inner(
    v: &Value,
    strip_generated_identity: bool,
    depth: usize,
    in_top_metadata: bool,
    in_status: bool,
    in_conditions: bool,
    extra_status_keys: &[String],
) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                if in_top_metadata && METADATA_VOLATILE_KEYS.contains(&k.as_str()) {
                    continue;
                }
                if strip_generated_identity
                    && in_top_metadata
                    && GENERATED_IDENTITY_KEYS.contains(&k.as_str())
                {
                    continue;
                }
                if in_status
                    && ((in_conditions && DEFAULT_STATUS_TIMESTAMP_KEYS.contains(&k.as_str()))
                        || extra_status_keys.iter().any(|ek| ek == k))
                {
                    continue;
                }

                let child_in_top_meta = depth == 0 && k == "metadata";
                let child_in_status = in_status || (depth == 0 && k == "status");
                let child_in_conditions = in_conditions || (child_in_status && k == "conditions");
                let canon = canonicalize_inner(
                    val,
                    strip_generated_identity,
                    depth + 1,
                    child_in_top_meta,
                    child_in_status,
                    child_in_conditions,
                    extra_status_keys,
                );
                if depth == 0 && k == "status" {
                    let empty_obj = canon.as_object().is_some_and(Map::is_empty);
                    if empty_obj || canon.is_null() {
                        continue;
                    }
                }
                out.insert(k.clone(), canon);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|elem| {
                    canonicalize_inner(
                        elem,
                        strip_generated_identity,
                        depth + 1,
                        false,
                        in_status,
                        in_conditions,
                        extra_status_keys,
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Strips volatile Kubernetes metadata (`metadata.resourceVersion`,
/// `metadata.managedFields`, `metadata.selfLink`, condition timestamps inside
/// `status.conditions`, `opts.extra_status_keys` inside `status`, and empty/null
/// root `status`).
///
/// When `opts.strip_generated_identity` is `true`, top-level
/// `metadata.{uid, creationTimestamp, generation}` are also stripped. Unscoped
/// (`gvr: None`) ignore rules in `opts.ignore_rules` are applied before
/// canonicalization; use [`canonicalize_value_for_gvr`] when the object's GVR is
/// known.
///
/// User fields inside `.spec` / `.data` (even if named `resourceVersion` or
/// `managedFields`) are preserved untouched.
#[must_use]
pub fn canonicalize_value(v: &Value, opts: &CanonicalizeOptions) -> Value {
    if opts.ignore_rules.iter().any(|r| r.gvr.is_none()) {
        let mut owned = v.clone();
        for rule in &opts.ignore_rules {
            if rule.gvr.is_none() {
                remove_ignored_path(&mut owned, &rule.steps);
            }
        }
        canonicalize_inner(
            &owned,
            opts.strip_generated_identity,
            0,
            false,
            false,
            false,
            &opts.extra_status_keys,
        )
    } else {
        canonicalize_inner(
            v,
            opts.strip_generated_identity,
            0,
            false,
            false,
            false,
            &opts.extra_status_keys,
        )
    }
}

/// Applies all ignore rules in `opts.ignore_rules` matching `gvr`, then
/// canonicalizes `v` using [`CanonicalizeOptions`].
#[must_use]
pub fn canonicalize_value_for_gvr(
    v: &Value,
    gvr: &GvrSelector,
    opts: &CanonicalizeOptions,
) -> Value {
    if opts.ignore_rules.iter().any(|r| r.applies_to(gvr)) {
        let mut owned = v.clone();
        for rule in &opts.ignore_rules {
            if rule.applies_to(gvr) {
                remove_ignored_path(&mut owned, &rule.steps);
            }
        }
        canonicalize_inner(
            &owned,
            opts.strip_generated_identity,
            0,
            false,
            false,
            false,
            &opts.extra_status_keys,
        )
    } else {
        canonicalize_inner(
            v,
            opts.strip_generated_identity,
            0,
            false,
            false,
            false,
            &opts.extra_status_keys,
        )
    }
}

/// Canonicalizes an extracted `.status` subtree.
#[must_use]
pub fn canonicalize_status(status: &Value, extra_volatile_keys: &[String]) -> Value {
    canonicalize_status_in_conditions(status, false, extra_volatile_keys)
}

/// Canonicalizes an extracted `.status` subtree or slice element, setting
/// `in_conditions = true` when canonicalizing an element extracted directly
/// from `status.conditions`.
#[must_use]
pub fn canonicalize_status_in_conditions(
    status: &Value,
    in_conditions: bool,
    extra_volatile_keys: &[String],
) -> Value {
    canonicalize_inner(
        status,
        false,
        1,
        false,
        true,
        in_conditions,
        extra_volatile_keys,
    )
}

fn metadata_eq_without_rv_and_managed(a: &Value, b: &Value) -> bool {
    let (Some(am), Some(bm)) = (a.as_object(), b.as_object()) else {
        return a == b;
    };
    let is_ignored = |k: &str| matches!(k, "resourceVersion" | "managedFields");
    let a_count = am.keys().filter(|k| !is_ignored(k)).count();
    let b_count = bm.keys().filter(|k| !is_ignored(k)).count();
    if a_count != b_count {
        return false;
    }
    for (k, av) in am {
        if is_ignored(k) {
            continue;
        }
        if bm.get(k) != Some(av) {
            return false;
        }
    }
    true
}

/// Returns `true` if `a` and `b` are JSON-equal after ignoring **only**
/// top-level `/metadata/resourceVersion` and `/metadata/managedFields`.
///
/// Explicitly preserves `lastTransitionTime`, `metadata.selfLink`, generated
/// identity fields, user `.spec`/`.data` fields named `resourceVersion` or
/// `managedFields`, nested `metadata` objects, and root `status`.
#[must_use]
pub fn eq_without_rv_and_managed(a: &Value, b: &Value) -> bool {
    let (Some(am), Some(bm)) = (a.as_object(), b.as_object()) else {
        return a == b;
    };
    if am.len() != bm.len() {
        return false;
    }
    for (k, av) in am {
        let Some(bv) = bm.get(k) else {
            return false;
        };
        if k == "metadata" {
            if !metadata_eq_without_rv_and_managed(av, bv) {
                return false;
            }
        } else if av != bv {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::parse_ignore_rules;
    use crate::types::IgnorePathRule;
    use serde_json::json;

    #[test]
    fn canonicalize_strips_volatile_metadata_and_preserves_user_payloads() {
        let a = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "cm",
                "uid": "uid-1",
                "generation": 1,
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "resourceVersion": "10",
                "managedFields": [{"manager": "op"}],
                "selfLink": "/api/v1/namespaces/default/configmaps/cm"
            },
            "data": {"resourceVersion": "user-v1", "managedFields": "keep-me"},
            "status": {}
        });
        let b = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "cm",
                "uid": "uid-2",
                "generation": 2,
                "creationTimestamp": "2026-12-26T00:00:00Z",
                "resourceVersion": "99"
            },
            "data": {"resourceVersion": "user-v1", "managedFields": "keep-me"},
            "status": null
        });

        let default_opts = CanonicalizeOptions::default();
        assert_ne!(
            canonicalize_value(&a, &default_opts),
            canonicalize_value(&b, &default_opts)
        );

        let strip_id_opts = CanonicalizeOptions {
            strip_generated_identity: true,
            ..CanonicalizeOptions::default()
        };
        let ca = canonicalize_value(&a, &strip_id_opts);
        let cb = canonicalize_value(&b, &strip_id_opts);
        assert_eq!(ca, cb);
        assert!(ca.get("status").is_none());
        assert_eq!(ca["data"]["resourceVersion"], json!("user-v1"));
        assert_eq!(ca["data"]["managedFields"], json!("keep-me"));

        let mut c = b;
        c["data"]["resourceVersion"] = json!("user-v2");
        assert_ne!(
            canonicalize_value(&a, &strip_id_opts),
            canonicalize_value(&c, &strip_id_opts)
        );
    }

    #[test]
    fn canonicalize_value_for_gvr_applies_scoped_ignore_rules_and_extra_status_keys() {
        let pod_gvr = GvrSelector::core("v1", "pods");
        let svc_gvr = GvrSelector::core("v1", "services");
        let opts = CanonicalizeOptions {
            strip_generated_identity: false,
            extra_status_keys: vec!["lastSyncTime".into()],
            ignore_rules: parse_ignore_rules(&[IgnorePathRule {
                gvr: Some(pod_gvr.clone()),
                path: vec!["spec".into(), "nodeName".into()],
            }]),
        };

        let a = json!({
            "metadata": {"name": "x"},
            "spec": {"nodeName": "node-a"},
            "status": {
                "lastSyncTime": "2026-01-01T00:00:00Z",
                "conditions": [
                    {
                        "type": "Ready",
                        "status": "True",
                        "lastTransitionTime": "2026-01-01T00:00:00Z",
                        "lastUpdateTime": "2026-01-01T00:00:01Z",
                        "lastHeartbeatTime": "2026-01-01T00:00:02Z",
                        "lastProbeTime": "2026-01-01T00:00:03Z"
                    }
                ]
            }
        });
        let b = json!({
            "metadata": {"name": "x"},
            "spec": {"nodeName": "node-b"},
            "status": {
                "lastSyncTime": "2026-12-26T00:00:00Z",
                "conditions": [
                    {
                        "type": "Ready",
                        "status": "True",
                        "lastTransitionTime": "2026-12-26T00:00:00Z",
                        "lastUpdateTime": "2026-12-26T00:00:01Z",
                        "lastHeartbeatTime": "2026-12-26T00:00:02Z",
                        "lastProbeTime": "2026-12-26T00:00:03Z"
                    }
                ]
            }
        });

        assert_eq!(
            canonicalize_value_for_gvr(&a, &pod_gvr, &opts),
            canonicalize_value_for_gvr(&b, &pod_gvr, &opts)
        );
        assert_ne!(
            canonicalize_value_for_gvr(&a, &svc_gvr, &opts),
            canonicalize_value_for_gvr(&b, &svc_gvr, &opts)
        );
        assert_eq!(
            canonicalize_status(&a["status"], &["lastSyncTime".into()]),
            canonicalize_status(&b["status"], &["lastSyncTime".into()])
        );
        assert_eq!(
            canonicalize_status_in_conditions(&a["status"]["conditions"][0], true, &[]),
            canonicalize_status_in_conditions(&b["status"]["conditions"][0], true, &[])
        );
    }

    #[test]
    fn eq_without_rv_and_managed_ignores_only_top_metadata_rv_and_managed_fields() {
        let base = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "cm",
                "resourceVersion": "1",
                "managedFields": [{"manager": "a"}]
            },
            "spec": {"resourceVersion": "spec-v1", "managedFields": "spec-mf"},
            "status": {
                "conditions": [{
                    "type": "Ready",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }]
            }
        });
        let changed_rv_and_mf = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "cm",
                "resourceVersion": "99"
            },
            "spec": {"resourceVersion": "spec-v1", "managedFields": "spec-mf"},
            "status": {
                "conditions": [{
                    "type": "Ready",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }]
            }
        });
        assert!(eq_without_rv_and_managed(&base, &changed_rv_and_mf));

        let mut changed_ltt = changed_rv_and_mf.clone();
        changed_ltt["status"]["conditions"][0]["lastTransitionTime"] =
            json!("2026-12-26T00:00:00Z");
        assert!(!eq_without_rv_and_managed(&base, &changed_ltt));

        let mut changed_spec_rv = changed_rv_and_mf.clone();
        changed_spec_rv["spec"]["resourceVersion"] = json!("spec-v2");
        assert!(!eq_without_rv_and_managed(&base, &changed_spec_rv));

        let mut changed_spec_mf = changed_rv_and_mf.clone();
        changed_spec_mf["spec"]["managedFields"] = json!("other");
        assert!(!eq_without_rv_and_managed(&base, &changed_spec_mf));

        let mut changed_self_link = changed_rv_and_mf;
        changed_self_link["metadata"]["selfLink"] = json!("/x");
        assert!(!eq_without_rv_and_managed(&base, &changed_self_link));
    }
}
