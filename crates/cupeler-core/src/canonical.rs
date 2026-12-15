//! Volatile-field canonicalization and child observable normalization.

use std::collections::BTreeMap;

use cupeler_types::IgnorePathRule;
use serde_json::{Map, Value};

use crate::snapshot::StoredObject;

const METADATA_VOLATILE_KEYS: &[&str] = &["resourceVersion", "managedFields", "selfLink"];
const CHILD_METADATA_VOLATILE_KEYS: &[&str] = &["uid", "creationTimestamp", "generation"];
const DEFAULT_STATUS_TIMESTAMP_KEYS: &[&str] = &[
    "lastTransitionTime",
    "lastUpdateTime",
    "lastHeartbeatTime",
    "lastProbeTime",
];

fn canonicalize_inner(
    v: &Value,
    strip_child_identity: bool,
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
                if strip_child_identity
                    && in_top_metadata
                    && CHILD_METADATA_VOLATILE_KEYS.contains(&k.as_str())
                {
                    continue;
                }
                if in_status
                    && in_conditions
                    && (DEFAULT_STATUS_TIMESTAMP_KEYS.contains(&k.as_str())
                        || extra_status_keys.iter().any(|ek| ek == k))
                {
                    continue;
                }

                let child_in_top_meta = depth == 0 && k == "metadata";
                let child_in_status = in_status || (depth == 0 && k == "status");
                let child_in_conditions = in_conditions || (child_in_status && k == "conditions");
                let canon = canonicalize_inner(
                    val,
                    strip_child_identity,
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
                        strip_child_identity,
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
/// `status.conditions`, and empty root `status`).
///
/// User fields inside `.data` / `.spec` (even if named `resourceVersion` or
/// `managedFields`) are preserved untouched.
#[must_use]
pub fn canonicalize_value(v: &Value, is_provisioned_child: bool) -> Value {
    canonicalize_inner(v, is_provisioned_child, 0, false, false, false, &[])
}

/// Canonicalizes an extracted `.status` subtree (or `.status.parents[*]` element).
#[must_use]
pub fn canonicalize_status(status: &Value, extra_volatile_keys: &[String]) -> Value {
    canonicalize_inner(status, false, 1, false, true, false, extra_volatile_keys)
}

fn remove_path(v: &mut Value, path: &[&str]) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    let Some(map) = v.as_object_mut() else {
        return;
    };
    if rest.is_empty() {
        map.remove(*first);
    } else if let Some(next) = map.get_mut(*first) {
        remove_path(next, rest);
    }
}

fn remove_owned_path(v: &mut Value, path: &[String]) {
    let refs: Vec<&str> = path.iter().map(String::as_str).collect();
    remove_path(v, &refs);
}

/// Normalizes a provisioned child object for prod vs shadow observable diffing.
///
/// Compares the entire object minus `.status`, resolving recreated owner UIDs
/// through `owner_uid_map` and removing server-allocated defaults (such as
/// `Service.spec.clusterIP`, `ports[*].nodePort`, `PVC.spec.volumeName`,
/// `Pod.spec.nodeName`) plus user-configured [`IgnorePathRule`]s.
#[must_use]
pub fn canonicalize_child_object(
    obj: &StoredObject,
    owner_uid_map: &BTreeMap<String, String>,
    ignore_paths: &[IgnorePathRule],
) -> Value {
    let mut raw = obj.raw.clone();
    if let Some(root) = raw.as_object_mut() {
        root.remove("status");
    }

    if !owner_uid_map.is_empty()
        && let Some(refs) = raw
            .pointer_mut("/metadata/ownerReferences")
            .and_then(Value::as_array_mut)
    {
        for owner_ref in refs {
            if let Some(uid_val) = owner_ref.get_mut("uid")
                && let Some(mapped) = uid_val.as_str().and_then(|u| owner_uid_map.get(u))
            {
                *uid_val = Value::String(mapped.clone());
            }
        }
    }

    // Built-in server-allocated fields per Kubernetes resource kind.
    if obj.key.gvr.group.is_empty() {
        match obj.key.gvr.resource.as_str() {
            "services" => {
                for p in [
                    &["spec", "clusterIP"][..],
                    &["spec", "clusterIPs"][..],
                    &["spec", "ipFamilies"][..],
                    &["spec", "ipFamilyPolicy"][..],
                    &["spec", "healthCheckNodePort"][..],
                ] {
                    remove_path(&mut raw, p);
                }
                if let Some(ports) = raw.pointer_mut("/spec/ports").and_then(Value::as_array_mut) {
                    for port in ports {
                        if let Some(m) = port.as_object_mut() {
                            m.remove("nodePort");
                        }
                    }
                }
            }
            "persistentvolumeclaims" => {
                remove_path(&mut raw, &["spec", "volumeName"]);
                remove_path(
                    &mut raw,
                    &["metadata", "annotations", "pv.kubernetes.io/bind-completed"],
                );
                remove_path(
                    &mut raw,
                    &[
                        "metadata",
                        "annotations",
                        "pv.kubernetes.io/bound-by-controller",
                    ],
                );
            }
            "pods" => {
                remove_path(&mut raw, &["spec", "nodeName"]);
            }
            _ => {}
        }
    }

    for rule in ignore_paths {
        if rule.gvr.as_ref().is_none_or(|g| g == &obj.key.gvr) {
            remove_owned_path(&mut raw, &rule.path);
        }
    }

    let mut canon = canonicalize_value(&raw, true);
    if let Some(meta) = canon.get_mut("metadata").and_then(Value::as_object_mut)
        && meta
            .get("annotations")
            .and_then(Value::as_object)
            .is_some_and(Map::is_empty)
    {
        meta.remove("annotations");
    }
    canon
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{GvrSelector, ObjectKey};
    use serde_json::json;

    #[test]
    fn strips_volatile_fields_and_preserves_parent_owner_uid() {
        let a = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "uid": "prod-child-uid",
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "resourceVersion": "42",
                "managedFields": [{"manager": "op"}],
                "ownerReferences": [{"uid": "parent-uid-1", "name": "gw"}]
            },
            "spec": {"ports": [{"port": 80}]},
            "status": {}
        });
        let b = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "uid": "shadow-child-uid",
                "creationTimestamp": "2026-12-14T00:00:00Z",
                "resourceVersion": "7",
                "ownerReferences": [{"uid": "parent-uid-1", "name": "gw"}]
            },
            "spec": {"ports": [{"port": 80}]}
        });
        assert_eq!(canonicalize_value(&a, true), canonicalize_value(&b, true));
        assert_ne!(canonicalize_value(&a, false), canonicalize_value(&b, false));
    }

    #[test]
    fn normalizes_condition_timestamps_without_stripping_user_payload_keys() {
        let a = json!({
            "metadata": {"name": "cm", "resourceVersion": "10"},
            "data": {"resourceVersion": "user-v1"},
            "status": {
                "conditions": [
                    {
                        "type": "Ready",
                        "status": "True",
                        "lastTransitionTime": "2026-01-01T00:00:00Z",
                        "lastUpdateTime": "2026-01-01T00:00:01Z"
                    }
                ]
            }
        });
        let b = json!({
            "metadata": {"name": "cm", "resourceVersion": "99"},
            "data": {"resourceVersion": "user-v2"},
            "status": {
                "conditions": [
                    {
                        "type": "Ready",
                        "status": "True",
                        "lastTransitionTime": "2026-12-14T12:00:00Z",
                        "lastUpdateTime": "2026-12-14T12:00:01Z"
                    }
                ]
            }
        });
        assert_eq!(
            canonicalize_status(&a["status"], &[]),
            canonicalize_status(&b["status"], &[])
        );
        // User payload under .data.resourceVersion is never dropped as metadata noise.
        assert_ne!(canonicalize_value(&a, false), canonicalize_value(&b, false));
    }

    #[test]
    fn child_object_canonicalization_resolves_owner_uids_and_ignores_server_ips() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "web");
        let prod_svc = StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "web",
                    "namespace": "apps",
                    "uid": "prod-svc-uid",
                    "annotations": {"sidecar.istio.io/status": "injected"},
                    "ownerReferences": [{"uid": "prod-sts-uid", "name": "sts"}]
                },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.0.1.5",
                    "clusterIPs": ["10.0.1.5"],
                    "ports": [{"port": 80, "nodePort": 30001}]
                }
            }),
        );
        let shadow_svc = StoredObject::new(
            svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "web",
                    "namespace": "apps",
                    "uid": "shadow-svc-uid",
                    "ownerReferences": [{"uid": "shadow-sts-uid", "name": "sts"}]
                },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.0.42",
                    "clusterIPs": ["10.96.0.42"],
                    "ports": [{"port": 80, "nodePort": 31009}]
                }
            }),
        );

        let uid_map = BTreeMap::from([("prod-sts-uid".into(), "shadow-sts-uid".into())]);
        let rules = vec![IgnorePathRule {
            gvr: None,
            path: vec![
                "metadata".into(),
                "annotations".into(),
                "sidecar.istio.io/status".into(),
            ],
        }];

        assert_eq!(
            canonicalize_child_object(&prod_svc, &uid_map, &rules),
            canonicalize_child_object(&shadow_svc, &BTreeMap::new(), &rules)
        );
    }
}
