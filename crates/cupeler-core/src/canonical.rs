//! Volatile-field canonicalization and child observable normalization.

use std::collections::BTreeMap;

use cupeler_types::IgnorePathRule;
use serde_json::{Map, Value};

use crate::ownership::{ParsedIgnorePathRule, parse_ignore_rules, remove_ignored_path};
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

fn strip_pod_service_account_token_volumes(raw: &mut Value) {
    let Some(spec) = raw.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    if let Some(volumes) = spec.get_mut("volumes").and_then(Value::as_array_mut) {
        volumes.retain(|v| {
            v.get("name")
                .and_then(Value::as_str)
                .is_none_or(|name| !name.starts_with("kube-api-access-"))
        });
        if volumes.is_empty() {
            spec.remove("volumes");
        }
    }
    for container_list in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(containers) = spec.get_mut(container_list).and_then(Value::as_array_mut) {
            for container in containers {
                if let Some(c_obj) = container.as_object_mut()
                    && let Some(mounts) =
                        c_obj.get_mut("volumeMounts").and_then(Value::as_array_mut)
                {
                    mounts.retain(|m| {
                        m.get("name")
                            .and_then(Value::as_str)
                            .is_none_or(|name| !name.starts_with("kube-api-access-"))
                    });
                    if mounts.is_empty() {
                        c_obj.remove("volumeMounts");
                    }
                }
            }
        }
    }
}

/// Normalizes a provisioned child object for prod vs shadow observable diffing
/// without target-manager filtering.
#[must_use]
pub fn canonicalize_child_object(
    obj: &StoredObject,
    owner_uid_map: &BTreeMap<String, String>,
    ignore_paths: &[IgnorePathRule],
) -> Value {
    canonicalize_child_object_for_target(obj, owner_uid_map, ignore_paths, None)
}

const BUILTIN_STAMPED_ANNOTATIONS: &[&str] = &[
    "deployment.kubernetes.io/revision",
    "deprecated.daemonset.template.generation",
    "pv.kubernetes.io/bind-completed",
    "pv.kubernetes.io/bound-by-controller",
    "volume.kubernetes.io/storage-provisioner",
    "volume.beta.kubernetes.io/storage-provisioner",
    "volume.kubernetes.io/selected-node",
    "batch.kubernetes.io/job-tracking",
];

const BUILTIN_CONTROLLER_FINALIZERS: &[&str] = &[
    "kubernetes.io/pvc-protection",
    "kubernetes.io/pv-protection",
    "service.kubernetes.io/load-balancer-cleanup",
    "batch.kubernetes.io/job-tracking",
];

/// Normalizes a provisioned child object for prod vs shadow observable diffing.
///
/// Compares the entire object minus `.status`, resolving recreated owner UIDs
/// through `owner_uid_map`, removing server-allocated defaults (while preserving
/// `"None"` on headless Services and requested `ipFamilyPolicy`), stripping
/// built-in/non-target stamped annotations and finalizers, and honoring
/// pre-parsed [`ParsedIgnorePathRule`]s.
#[must_use]
pub fn canonicalize_child_object_for_target(
    obj: &StoredObject,
    owner_uid_map: &BTreeMap<String, String>,
    ignore_paths: &[IgnorePathRule],
    target_managers: Option<&std::collections::BTreeSet<String>>,
) -> Value {
    let parsed_rules = parse_ignore_rules(ignore_paths);
    canonicalize_child_object_with_parsed_rules(obj, owner_uid_map, &parsed_rules, target_managers)
}

/// Normalizes a provisioned child object using pre-parsed [`ParsedIgnorePathRule`]s
/// compiled once per diff pass.
#[must_use]
pub fn canonicalize_child_object_with_parsed_rules(
    obj: &StoredObject,
    owner_uid_map: &BTreeMap<String, String>,
    ignore_rules: &[ParsedIgnorePathRule],
    target_managers: Option<&std::collections::BTreeSet<String>>,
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
                let is_headless = raw.pointer("/spec/clusterIP").and_then(Value::as_str)
                    == Some("None")
                    || raw.pointer("/spec/clusterIPs/0").and_then(Value::as_str) == Some("None");
                for p in [
                    &["spec", "clusterIP"][..],
                    &["spec", "clusterIPs"][..],
                    &["spec", "ipFamilies"][..],
                    &["spec", "healthCheckNodePort"][..],
                ] {
                    remove_path(&mut raw, p);
                }
                if is_headless
                    && let Some(spec_obj) = raw.get_mut("spec").and_then(Value::as_object_mut)
                {
                    spec_obj.insert("clusterIP".into(), Value::String("None".into()));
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
            }
            "pods" => {
                remove_path(&mut raw, &["spec", "nodeName"]);
                strip_pod_service_account_token_volumes(&mut raw);
            }
            _ => {}
        }
    }

    for ann in BUILTIN_STAMPED_ANNOTATIONS {
        remove_path(&mut raw, &["metadata", "annotations", ann]);
    }
    if let Some(finalizers) = raw
        .pointer_mut("/metadata/finalizers")
        .and_then(Value::as_array_mut)
    {
        finalizers.retain(|f| {
            f.as_str()
                .is_none_or(|name| !BUILTIN_CONTROLLER_FINALIZERS.contains(&name))
        });
    }

    if let Some(targets) = target_managers
        && obj.managers().any(|m| targets.contains(m))
    {
        for (path, owners) in obj.managed_field_path_all_owners() {
            if owners.iter().any(|owner| targets.contains(owner)) {
                continue;
            }
            if let Some(ann_key) = path.strip_prefix("f:metadata.f:annotations.f:") {
                remove_path(&mut raw, &["metadata", "annotations", ann_key]);
            } else if let Some(lbl_key) = path.strip_prefix("f:metadata.f:labels.f:") {
                remove_path(&mut raw, &["metadata", "labels", lbl_key]);
            }
        }
    }

    for rule in ignore_rules {
        if rule.applies_to(&obj.key.gvr) {
            remove_ignored_path(&mut raw, &rule.steps);
        }
    }

    let mut canon = canonicalize_value(&raw, true);
    if let Some(meta) = canon.get_mut("metadata").and_then(Value::as_object_mut) {
        for field in ["annotations", "labels"] {
            if meta
                .get(field)
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty)
            {
                meta.remove(field);
            }
        }
        if meta
            .get("finalizers")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            meta.remove("finalizers");
        }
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

    #[test]
    fn headless_service_and_builtin_metadata_stamps_are_handled_correctly() {
        let svc_gvr = GvrSelector::core("v1", "services");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");

        let headless_svc = StoredObject::new(
            ObjectKey::namespaced(svc_gvr.clone(), "apps", "svc"),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "svc", "namespace": "apps"},
                "spec": {"clusterIP": "None", "clusterIPs": ["None"], "ports": [{"port": 80}]}
            }),
        );
        let allocated_svc_a = StoredObject::new(
            ObjectKey::namespaced(svc_gvr.clone(), "apps", "svc"),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "svc", "namespace": "apps"},
                "spec": {"clusterIP": "10.96.0.10", "clusterIPs": ["10.96.0.10"], "ports": [{"port": 80}]}
            }),
        );
        let allocated_svc_b = StoredObject::new(
            ObjectKey::namespaced(svc_gvr, "apps", "svc"),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "svc", "namespace": "apps"},
                "spec": {"clusterIP": "10.96.55.99", "clusterIPs": ["10.96.55.99"], "ports": [{"port": 80}]}
            }),
        );

        let empty_uid_map = BTreeMap::new();
        assert_eq!(
            canonicalize_child_object(&allocated_svc_a, &empty_uid_map, &[]),
            canonicalize_child_object(&allocated_svc_b, &empty_uid_map, &[])
        );
        assert_ne!(
            canonicalize_child_object(&headless_svc, &empty_uid_map, &[]),
            canonicalize_child_object(&allocated_svc_a, &empty_uid_map, &[])
        );

        let prod_dep = StoredObject::new(
            ObjectKey::namespaced(dep_gvr.clone(), "apps", "web"),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web",
                    "namespace": "apps",
                    "annotations": {"deployment.kubernetes.io/revision": "4"}
                },
                "spec": {"replicas": 1}
            }),
        );
        let shadow_dep = StoredObject::new(
            ObjectKey::namespaced(dep_gvr, "apps", "web"),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web", "namespace": "apps"},
                "spec": {"replicas": 1}
            }),
        );
        assert_eq!(
            canonicalize_child_object(&prod_dep, &empty_uid_map, &[]),
            canonicalize_child_object(&shadow_dep, &empty_uid_map, &[])
        );

        let job_key = ObjectKey::namespaced(GvrSelector::new("batch", "v1", "jobs"), "apps", "run");
        let prod_job = StoredObject::new(
            job_key.clone(),
            json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": "run",
                    "namespace": "apps",
                    "finalizers": ["batch.kubernetes.io/job-tracking"]
                },
                "spec": {"completions": 1}
            }),
        );
        let shadow_job = StoredObject::new(
            job_key,
            json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {"name": "run", "namespace": "apps"},
                "spec": {"completions": 1}
            }),
        );
        assert_eq!(
            canonicalize_child_object(&prod_job, &empty_uid_map, &[]),
            canonicalize_child_object(&shadow_job, &empty_uid_map, &[])
        );
    }

    #[test]
    fn ignore_paths_supports_wildcard_lists_and_keyed_selectors() {
        let pod_key = ObjectKey::namespaced(GvrSelector::core("v1", "pods"), "apps", "app-0");
        let prod_pod = StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "app-0", "namespace": "apps"},
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:prod"}
                    ]
                }
            }),
        );
        let shadow_sidecar_diff = StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "app-0", "namespace": "apps"},
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:shadow"}
                    ]
                }
            }),
        );
        let shadow_app_diff = StoredObject::new(
            pod_key,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "app-0", "namespace": "apps"},
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v2"},
                        {"name": "sidecar", "image": "sidecar:shadow"}
                    ]
                }
            }),
        );

        let wildcard_rules = vec![IgnorePathRule {
            gvr: None,
            path: vec!["spec".into(), "containers".into(), "image".into()],
        }];
        let uid_map = BTreeMap::new();
        assert_eq!(
            canonicalize_child_object(&prod_pod, &uid_map, &wildcard_rules),
            canonicalize_child_object(&shadow_app_diff, &uid_map, &wildcard_rules)
        );

        let sidecar_rules = vec![IgnorePathRule {
            gvr: None,
            path: vec![
                "spec".into(),
                "containers".into(),
                "k:{\"name\":\"sidecar\"}".into(),
                "image".into(),
            ],
        }];
        assert_eq!(
            canonicalize_child_object(&prod_pod, &uid_map, &sidecar_rules),
            canonicalize_child_object(&shadow_sidecar_diff, &uid_map, &sidecar_rules)
        );
        assert_ne!(
            canonicalize_child_object(&prod_pod, &uid_map, &sidecar_rules),
            canonicalize_child_object(&shadow_app_diff, &uid_map, &sidecar_rules)
        );
    }

    #[test]
    fn preserves_service_ip_family_policy_while_normalizing_cluster_ips() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "api");
        let prod_svc = StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "api", "namespace": "apps"},
                "spec": {
                    "clusterIP": "10.96.0.10",
                    "clusterIPs": ["10.96.0.10"],
                    "ipFamilies": ["IPv4"],
                    "ipFamilyPolicy": "PreferDualStack",
                    "ports": [{"port": 80}]
                }
            }),
        );
        let shadow_same_policy = StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "api", "namespace": "apps"},
                "spec": {
                    "clusterIP": "10.96.88.20",
                    "clusterIPs": ["10.96.88.20"],
                    "ipFamilies": ["IPv4"],
                    "ipFamilyPolicy": "PreferDualStack",
                    "ports": [{"port": 80}]
                }
            }),
        );
        let shadow_wrong_policy = StoredObject::new(
            svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "api", "namespace": "apps"},
                "spec": {
                    "clusterIP": "10.96.88.20",
                    "clusterIPs": ["10.96.88.20"],
                    "ipFamilies": ["IPv4"],
                    "ipFamilyPolicy": "SingleStack",
                    "ports": [{"port": 80}]
                }
            }),
        );

        let empty = BTreeMap::new();
        assert_eq!(
            canonicalize_child_object(&prod_svc, &empty, &[]),
            canonicalize_child_object(&shadow_same_policy, &empty, &[])
        );
        assert_ne!(
            canonicalize_child_object(&prod_svc, &empty, &[]),
            canonicalize_child_object(&shadow_wrong_policy, &empty, &[])
        );
    }

    #[test]
    fn normalizes_pod_sa_volumes_pvc_annotations_coowned_labels_and_top_level_status_keys() {
        // Top-level extraVolatileStatusKeys work outside status.conditions.
        let st_a = json!({"phase": "Ready", "lastSyncTime": "2026-01-01T00:00:00Z"});
        let st_b = json!({"phase": "Ready", "lastSyncTime": "2026-12-18T00:00:00Z"});
        assert_eq!(
            canonicalize_status(&st_a, &["lastSyncTime".into()]),
            canonicalize_status(&st_b, &["lastSyncTime".into()])
        );
        // Condition element extracted directly from status.conditions strips lastTransitionTime.
        let cond_a = json!({"type": "Ready", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"});
        let cond_b = json!({"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-18T00:00:00Z"});
        assert_eq!(
            canonicalize_status_in_conditions(&cond_a, true, &[]),
            canonicalize_status_in_conditions(&cond_b, true, &[])
        );

        // Directly provisioned Pods strip kube-api-access-* volumes and mounts.
        let pod_key = ObjectKey::namespaced(GvrSelector::core("v1", "pods"), "apps", "worker");
        let prod_pod = StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "worker", "namespace": "apps"},
                "spec": {
                    "nodeName": "node-a",
                    "volumes": [
                        {"name": "data", "emptyDir": {}},
                        {"name": "kube-api-access-abc12", "projected": {}}
                    ],
                    "containers": [{
                        "name": "worker",
                        "image": "busybox",
                        "volumeMounts": [
                            {"name": "data", "mountPath": "/data"},
                            {"name": "kube-api-access-abc12", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}
                        ]
                    }]
                }
            }),
        );
        let shadow_pod = StoredObject::new(
            pod_key,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "worker", "namespace": "apps"},
                "spec": {
                    "volumes": [
                        {"name": "data", "emptyDir": {}},
                        {"name": "kube-api-access-zzz99", "projected": {}}
                    ],
                    "containers": [{
                        "name": "worker",
                        "image": "busybox",
                        "volumeMounts": [
                            {"name": "data", "mountPath": "/data"},
                            {"name": "kube-api-access-zzz99", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}
                        ]
                    }]
                }
            }),
        );
        assert_eq!(
            canonicalize_child_object(&prod_pod, &BTreeMap::new(), &[]),
            canonicalize_child_object(&shadow_pod, &BTreeMap::new(), &[])
        );

        // Bound PVC storage-provisioner/selected-node stamps & co-owned SSA labels with dot leaves.
        let pvc_key = ObjectKey::namespaced(
            GvrSelector::core("v1", "persistentvolumeclaims"),
            "apps",
            "data-0",
        );
        let prod_pvc = StoredObject::new(
            pvc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {
                    "name": "data-0",
                    "namespace": "apps",
                    "labels": {"app": "db", "argocd.argoproj.io/instance": "prod"},
                    "annotations": {
                        "volume.kubernetes.io/storage-provisioner": "ebs.csi.aws.com",
                        "volume.beta.kubernetes.io/storage-provisioner": "ebs.csi.aws.com",
                        "volume.kubernetes.io/selected-node": "node-1"
                    },
                    "managedFields": [
                        {
                            "manager": "manager",
                            "operation": "Apply",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:app": {".": {}}}}}
                        },
                        {
                            "manager": "argocd",
                            "operation": "Apply",
                            "fieldsV1": {
                                "f:metadata": {
                                    "f:labels": {
                                        "f:app": {".": {}},
                                        "f:argocd.argoproj.io/instance": {".": {}}
                                    }
                                }
                            }
                        }
                    ]
                },
                "spec": {"volumeName": "pv-123"}
            }),
        );
        let shadow_pvc = StoredObject::new(
            pvc_key,
            json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {
                    "name": "data-0",
                    "namespace": "apps",
                    "labels": {"app": "db"},
                    "managedFields": [
                        {
                            "manager": "manager",
                            "operation": "Apply",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:app": {".": {}}}}}
                        }
                    ]
                },
                "spec": {}
            }),
        );
        let targets = std::collections::BTreeSet::from(["manager".to_string()]);
        assert_eq!(
            canonicalize_child_object_for_target(&prod_pvc, &BTreeMap::new(), &[], Some(&targets)),
            canonicalize_child_object_for_target(
                &shadow_pvc,
                &BTreeMap::new(),
                &[],
                Some(&targets)
            )
        );
    }
}
