//! Snapshot sanitization: isolates clean oracle inputs by stripping
//! controller-provisioned children, controller-owned `.status` (whole or shared
//! slice), and leader-election `Lease`s, while preserving parent `uid` and
//! `generation`, `recoveryEvidence` shells, and `replayExternalStatus` maps.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{
    ChildSelector, CupelSpec, GvrSelector, ObjectKey, StatusStripKind, StatusStripRule,
};
use serde_json::{Map, Value, json};

use crate::discovery::DiscoveredFootprint;
use crate::ownership::{StatusOwnership, is_noise_gvr, lease_gvr};
use crate::snapshot::{ClusterSnapshot, StoredObject};

/// Sanitized seed snapshot ready for direct storage pre-seeding (`kine`) and
/// shadow run execution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SanitizedSeed {
    /// Surviving objects with exact `metadata.uid` and `metadata.generation`.
    pub objects: BTreeMap<ObjectKey, StoredObject>,
    /// Controller-provisioned child objects stripped before shadow boot.
    pub stripped_children: BTreeSet<ObjectKey>,
    /// Subset of `stripped_children` matched solely via explicit `managedFields` attribution.
    /// Remediation skips deleting these from production to prevent accidental deletion.
    pub manager_only_stripped: BTreeSet<ObjectKey>,
    /// Child keys retained only as metadata shells (MIP-0003 §2.3).
    pub recovery_evidence_keys: BTreeSet<ObjectKey>,
    /// Environment-owned `.status` fragments captured from prod before stripping.
    pub external_status_replay_map: BTreeMap<ObjectKey, Value>,
}

fn matches_child_selector(obj: &StoredObject, selectors: &[ChildSelector]) -> bool {
    selectors.iter().any(|sel| {
        if obj.key.gvr != sel.gvr {
            return false;
        }
        if let Some(ns) = &sel.namespace
            && obj.key.namespace.as_deref() != Some(ns.as_str())
        {
            return false;
        }
        if sel.match_labels.is_empty() {
            return true;
        }
        sel.match_labels
            .iter()
            .all(|(k, v)| obj.label(k) == Some(v.as_str()))
    })
}

fn collect_input_parent_uids(
    prod: &ClusterSnapshot,
    footprint: &DiscoveredFootprint,
) -> BTreeSet<String> {
    let mut uids = BTreeSet::new();
    for obj in prod.objects.values() {
        let is_input = footprint.input_gvrs.contains(&obj.key.gvr);
        if is_input && let Some(uid) = obj.uid() {
            uids.insert(uid.to_string());
        }
    }
    uids
}

fn collect_all_live_uids(prod: &ClusterSnapshot) -> BTreeSet<String> {
    prod.objects
        .values()
        .filter_map(|obj| obj.uid().map(ToString::to_string))
        .collect()
}

fn kind_matches_resource(kind: &str, resource: &str) -> bool {
    if kind.is_empty() || resource.is_empty() {
        return false;
    }
    let k = kind.to_ascii_lowercase();
    let r = resource.to_ascii_lowercase();
    if k == r || format!("{k}s") == r {
        return true;
    }
    if (k.ends_with('s') || k.ends_with('x') || k.ends_with("ch") || k.ends_with("sh"))
        && format!("{k}es") == r
    {
        return true;
    }
    if let Some(stem) = k.strip_suffix('y')
        && !matches!(
            stem.as_bytes().last().copied(),
            Some(b'a' | b'e' | b'i' | b'o' | b'u')
        )
        && format!("{stem}ies") == r
    {
        return true;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildOwnership {
    None,
    Strong,
    ManagerOnly,
}

fn is_namespace_gvr(gvr: &GvrSelector) -> bool {
    gvr.group.is_empty() && gvr.version == "v1" && gvr.resource == "namespaces"
}

fn classify_child_ownership(
    obj: &StoredObject,
    parent_uids: &BTreeSet<String>,
    all_live_uids: &BTreeSet<String>,
    footprint: &DiscoveredFootprint,
    extra_selectors: &[ChildSelector],
) -> ChildOwnership {
    if is_namespace_gvr(&obj.key.gvr) || is_noise_gvr(&obj.key.gvr) {
        return ChildOwnership::None;
    }
    if matches_child_selector(obj, extra_selectors) {
        return ChildOwnership::Strong;
    }
    let owner_refs = obj.owner_references();
    if owner_refs.iter().any(|r| parent_uids.contains(&r.uid)) {
        return ChildOwnership::Strong;
    }
    // If an object is owned by another live object outside our controller's
    // input GVRs (for example a Pod owning a v1/Service), leave it untouched.
    let owned_by_live_non_input = owner_refs
        .iter()
        .any(|r| all_live_uids.contains(&r.uid) && !parent_uids.contains(&r.uid));
    if owned_by_live_non_input {
        return ChildOwnership::None;
    }
    // Fail closed if malformed ownerReferences exist: do not guess ownership from
    // dangling refs or managedFields when metadata.ownerReferences could not be parsed cleanly.
    if obj.has_malformed_owner_references() {
        return ChildOwnership::None;
    }
    if footprint.output_gvrs.contains(&obj.key.gvr) {
        // An orphaned child whose input parent was deleted carries a dangling
        // ownerReference whose apiVersion + kind match a watched input GVR.
        let owns_via_deleted_input = owner_refs.iter().any(|r| {
            !all_live_uids.contains(&r.uid)
                && footprint.input_gvrs.iter().any(|g| {
                    g.api_version() == r.api_version && kind_matches_resource(&r.kind, &g.resource)
                })
        });
        if owns_via_deleted_input {
            return ChildOwnership::Strong;
        }
        // Only explicit fieldManagers may attribute unowned children; never use
        // generic inferred container/deployment names like "manager".
        if !footprint.explicit_field_managers.is_empty() {
            let mut mgrs = obj.managers().peekable();
            if mgrs.peek().is_some() && mgrs.all(|m| footprint.explicit_field_managers.contains(m))
            {
                return ChildOwnership::ManagerOnly;
            }
        }
    }
    ChildOwnership::None
}

fn is_target_lease(obj: &StoredObject, footprint: &DiscoveredFootprint, target_ns: &str) -> bool {
    if obj.key.gvr != lease_gvr() {
        return false;
    }
    if obj.key.namespace.as_deref() != Some(target_ns) {
        return false;
    }
    if obj
        .managers()
        .any(|m| footprint.target_managers.contains(m))
    {
        return true;
    }
    footprint
        .target_managers
        .iter()
        .any(|m| obj.key.name == *m || obj.key.name.starts_with(&format!("{m}-")))
}

fn build_recovery_evidence_shell(obj: &StoredObject) -> StoredObject {
    let meta = obj
        .raw
        .get("metadata")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut kept_meta = Map::new();
    for field in [
        "name",
        "namespace",
        "uid",
        "generation",
        "creationTimestamp",
        "ownerReferences",
        "labels",
        "annotations",
    ] {
        if let Some(val) = meta.get(field) {
            kept_meta.insert(field.to_string(), val.clone());
        }
    }
    let shell = json!({
        "apiVersion": obj.api_version,
        "kind": obj.kind,
        "metadata": Value::Object(kept_meta),
    });
    StoredObject::new(obj.key.clone(), shell)
}

fn extract_status_path(status: &Value, path: &[String]) -> Option<Value> {
    let mut cur = status;
    for seg in path {
        cur = cur.get(seg.as_str())?;
    }
    Some(cur.clone())
}

fn insert_status_path(dest: &mut Map<String, Value>, path: &[String], val: Value) {
    if path.is_empty() {
        return;
    }
    if path.len() == 1 {
        dest.insert(path[0].clone(), val);
        return;
    }
    let entry = dest
        .entry(path[0].clone())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(nested) = entry {
        insert_status_path(nested, &path[1..], val);
    }
}

fn capture_external_status(prod: &ClusterSnapshot, spec: &CupelSpec) -> BTreeMap<ObjectKey, Value> {
    let mut replay = BTreeMap::new();
    if !spec.replay_external_status.enabled {
        return replay;
    }
    for (key, obj) in &prod.objects {
        let Some(status) = obj.raw.get("status") else {
            continue;
        };
        let mut captured = Map::new();
        for rule in &spec.replay_external_status.rules {
            if rule.gvr != key.gvr {
                continue;
            }
            if rule.status_paths.is_empty() {
                if let Some(m) = status.as_object() {
                    for (k, v) in m {
                        captured.insert(k.clone(), v.clone());
                    }
                }
            } else {
                for path in &rule.status_paths {
                    if let Some(fragment) = extract_status_path(status, path) {
                        insert_status_path(&mut captured, path, fragment);
                    }
                }
            }
        }
        if !captured.is_empty() {
            replay.insert(key.clone(), Value::Object(captured));
        }
    }
    replay
}

/// Strips a [`StatusStripRule`] from a raw Kubernetes object in place.
pub fn apply_status_strip_rule(raw: &mut Value, rule: &StatusStripRule) -> bool {
    match rule.kind {
        StatusStripKind::WholeStatus => raw
            .as_object_mut()
            .is_some_and(|m| m.remove("status").is_some()),
        StatusStripKind::SharedSliceByField => {
            let (Some(field), Some(value)) = (&rule.field, &rule.value) else {
                return false;
            };
            if rule.slice_path.is_empty() {
                return false;
            }
            let Some(last) = rule.slice_path.last() else {
                return false;
            };
            let mut cursor = &mut *raw;
            for seg in &rule.slice_path[..rule.slice_path.len() - 1] {
                let Some(next) = cursor.get_mut(seg.as_str()) else {
                    return false;
                };
                cursor = next;
            }
            let Some(parent_obj) = cursor.as_object_mut() else {
                return false;
            };
            let Some(arr) = parent_obj.get_mut(last).and_then(Value::as_array_mut) else {
                return false;
            };
            let before = arr.len();
            arr.retain(|item| item.get(field.as_str()).and_then(Value::as_str) != Some(value));
            let changed = arr.len() != before;
            if arr.is_empty() {
                parent_obj.remove(last);
            }
            if changed {
                prune_empty_status(raw);
            }
            changed
        }
    }
}

fn prune_empty_status(raw: &mut Value) {
    if raw
        .get("status")
        .and_then(Value::as_object)
        .is_some_and(Map::is_empty)
        && let Some(m) = raw.as_object_mut()
    {
        m.remove("status");
    }
}

/// Sanitizes a production snapshot into clean oracle inputs.
#[must_use]
pub fn sanitize_snapshot(
    prod: &ClusterSnapshot,
    footprint: &DiscoveredFootprint,
    spec: &CupelSpec,
    target_namespace: &str,
) -> SanitizedSeed {
    let external_status_replay_map = capture_external_status(prod, spec);
    let parent_uids = collect_input_parent_uids(prod, footprint);
    let all_live_uids = collect_all_live_uids(prod);
    let status_ownership = StatusOwnership::new(spec, footprint);

    let mut seed = SanitizedSeed {
        external_status_replay_map,
        ..SanitizedSeed::default()
    };

    for (key, obj) in &prod.objects {
        if spec.pod_overrides.strip_leader_elect_flags
            && is_target_lease(obj, footprint, target_namespace)
        {
            seed.stripped_children.insert(key.clone());
            continue;
        }

        if !is_namespace_gvr(&key.gvr)
            && matches_child_selector(obj, &spec.discovery.recovery_evidence)
        {
            seed.recovery_evidence_keys.insert(key.clone());
            seed.objects
                .insert(key.clone(), build_recovery_evidence_shell(obj));
            continue;
        }

        match classify_child_ownership(
            obj,
            &parent_uids,
            &all_live_uids,
            footprint,
            &spec.discovery.extra_child_selectors,
        ) {
            ChildOwnership::Strong => {
                seed.stripped_children.insert(key.clone());
                continue;
            }
            ChildOwnership::ManagerOnly => {
                seed.stripped_children.insert(key.clone());
                seed.manager_only_stripped.insert(key.clone());
                continue;
            }
            ChildOwnership::None => {}
        }

        let mut clean = obj.clone();
        for rule in status_ownership.rules_for(&key.gvr) {
            apply_status_strip_rule(&mut clean.raw, rule);
        }
        prune_empty_status(&mut clean.raw);
        seed.objects.insert(key.clone(), clean);
    }

    seed
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{
        ChildSelector, DiffPolicy, DiscoveryPolicy, ExternalStatusRule, ReplayExternalStatusPolicy,
        TargetRef,
    };

    fn test_spec() -> CupelSpec {
        CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "minkgw-controller".into(),
                namespace: None,
            },
            mode: cupeler_types::AssayMode::Audit,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: DiscoveryPolicy {
                recovery_evidence: vec![ChildSelector {
                    gvr: GvrSelector::new("apps", "v1", "deployments"),
                    match_labels: BTreeMap::from([("recovery".into(), "true".into())]),
                    namespace: None,
                }],
                extra_child_selectors: vec![ChildSelector {
                    gvr: GvrSelector::core("v1", "secrets"),
                    match_labels: BTreeMap::from([("owned-by".into(), "op".into())]),
                    namespace: None,
                }],
                ..DiscoveryPolicy::default()
            },
            status_strip: vec![StatusStripRule::shared_slice_by_field(
                GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
                vec!["status".into(), "parents".into()],
                "controllerName",
                "minkgw.io/gw",
            )],
            replay_external_status: ReplayExternalStatusPolicy {
                enabled: true,
                rules: vec![ExternalStatusRule {
                    gvr: GvrSelector::core("v1", "services"),
                    status_paths: vec![vec!["loadBalancer".into()]],
                }],
            },
            pod_overrides: Default::default(),
            sandbox: Default::default(),
            diff: DiffPolicy::default(),
            remediation: Default::default(),
        }
    }

    #[test]
    fn sanitize_preserves_uid_generation_shared_slices_and_replay_status() {
        let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let svc_gvr = GvrSelector::core("v1", "services");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let secret_gvr = GvrSelector::core("v1", "secrets");
        let lease_gvr = GvrSelector::new("coordination.k8s.io", "v1", "leases");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            ObjectKey::namespaced(gw_gvr.clone(), "infra", "gw"),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-99", "generation": 7},
                "spec": {"gatewayClassName": "minkgw"},
                "status": {"conditions": [{"type": "Accepted", "status": "True"}]}
            }),
        ));
        prod.insert(StoredObject::new(
            ObjectKey::namespaced(route_gvr.clone(), "apps", "r"),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 3},
                "spec": {"parentRefs": [{"name": "gw"}]},
                "status": {
                    "parents": [
                        {"controllerName": "minkgw.io/gw", "parentRef": {"name": "gw"}},
                        {"controllerName": "other.io/gw", "parentRef": {"name": "other"}}
                    ]
                }
            }),
        ));
        let svc_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "gw-svc");
        prod.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "gw-svc",
                    "namespace": "infra",
                    "uid": "svc-uid-1",
                    "ownerReferences": [{"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "name": "gw", "uid": "gw-uid-99", "controller": true}]
                },
                "spec": {"type": "LoadBalancer"},
                "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}}
            }),
        ));
        let dep_key = ObjectKey::namespaced(dep_gvr.clone(), "infra", "gw-dp");
        prod.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "gw-dp",
                    "namespace": "infra",
                    "uid": "dp-uid-1",
                    "labels": {"recovery": "true"},
                    "ownerReferences": [{"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "name": "gw", "uid": "gw-uid-99"}]
                },
                "spec": {"replicas": 2},
                "status": {"readyReplicas": 2}
            }),
        ));
        let sec_key = ObjectKey::namespaced(secret_gvr, "other-ns", "ca");
        prod.insert(StoredObject::new(
            sec_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "ca", "namespace": "other-ns", "labels": {"owned-by": "op"}},
                "data": {"tls.crt": "AA=="}
            }),
        ));
        let lease_key = ObjectKey::namespaced(lease_gvr, "minkgw-system", "minkgw-controller-lock");
        prod.insert(StoredObject::new(
            lease_key.clone(),
            json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "minkgw-controller-lock", "namespace": "minkgw-system"}
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([gw_gvr.clone(), route_gvr.clone()]),
            output_gvrs: BTreeSet::from([svc_gvr, dep_gvr]),
            status_output_gvrs: BTreeSet::from([gw_gvr.clone(), route_gvr.clone()]),
            explicit_field_managers: BTreeSet::new(),
            target_managers: BTreeSet::from(["minkgw-controller".into()]),
            ..DiscoveredFootprint::default()
        };

        let seed = sanitize_snapshot(&prod, &footprint, &test_spec(), "minkgw-system");
        // Child Service, extra-selector Secret, and Lease are stripped.
        assert!(seed.stripped_children.contains(&svc_key));
        assert!(seed.stripped_children.contains(&sec_key));
        assert!(seed.stripped_children.contains(&lease_key));
        assert!(!seed.objects.contains_key(&svc_key));

        // External LB status of stripped Service was captured for replay!
        assert_eq!(
            seed.external_status_replay_map.get(&svc_key),
            Some(&json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}}))
        );

        // Recovery evidence shell keeps uid/ownerReferences but drops spec/status.
        assert!(seed.recovery_evidence_keys.contains(&dep_key));
        let shell = &seed.objects[&dep_key];
        assert_eq!(shell.uid(), Some("dp-uid-1"));
        assert!(shell.raw.get("spec").is_none());
        assert!(shell.raw.get("status").is_none());

        // Gateway keeps uid and generation, whole status stripped.
        let gw = &seed.objects[&ObjectKey::namespaced(gw_gvr, "infra", "gw")];
        assert_eq!(gw.uid(), Some("gw-uid-99"));
        assert_eq!(gw.generation(), Some(7));
        assert!(gw.raw.get("status").is_none());

        // TCPRoute keeps sibling controller's status.parents entry and drops ours.
        let route = &seed.objects[&ObjectKey::namespaced(route_gvr, "apps", "r")];
        assert_eq!(
            route.raw.pointer("/status/parents"),
            Some(&json!([{"controllerName": "other.io/gw", "parentRef": {"name": "other"}}]))
        );
    }

    #[test]
    fn unrelated_pod_owned_service_survives_sanitization_with_v1_configmap_input() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let pod_gvr = GvrSelector::core("v1", "pods");
        let svc_gvr = GvrSelector::core("v1", "services");

        let cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "app-config");
        let pod_key = ObjectKey::namespaced(pod_gvr, "apps", "web-0");
        let pod_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "unrelated-pod-svc");
        let dangling_pod_svc_key =
            ObjectKey::namespaced(svc_gvr.clone(), "apps", "dangling-pod-svc");
        let target_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "cm-derived-svc");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            cm_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "app-config", "namespace": "apps", "uid": "cm-uid-1"}
            }),
        ));
        prod.insert(StoredObject::new(
            pod_key,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web-0", "namespace": "apps", "uid": "pod-uid-1"}
            }),
        ));
        prod.insert(StoredObject::new(
            pod_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "unrelated-pod-svc",
                    "namespace": "apps",
                    "uid": "svc-pod-1",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": "web-0",
                        "uid": "pod-uid-1",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        prod.insert(StoredObject::new(
            dangling_pod_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "dangling-pod-svc",
                    "namespace": "apps",
                    "uid": "svc-pod-2",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": "gone-pod",
                        "uid": "pod-uid-deleted",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        prod.insert(StoredObject::new(
            target_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "cm-derived-svc",
                    "namespace": "apps",
                    "uid": "svc-cm-1",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "app-config",
                        "uid": "cm-uid-1",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([cm_gvr]),
            output_gvrs: BTreeSet::from([svc_gvr]),
            status_output_gvrs: BTreeSet::new(),
            explicit_field_managers: BTreeSet::from(["configmap-sync".into()]),
            target_managers: BTreeSet::from(["configmap-sync".into()]),
            ..DiscoveredFootprint::default()
        };

        let seed = sanitize_snapshot(&prod, &footprint, &test_spec(), "apps");
        assert!(seed.stripped_children.contains(&target_svc_key));
        assert!(!seed.stripped_children.contains(&pod_svc_key));
        assert!(!seed.stripped_children.contains(&dangling_pod_svc_key));
        assert!(seed.objects.contains_key(&cm_key));
        assert!(seed.objects.contains_key(&pod_svc_key));
        assert!(seed.objects.contains_key(&dangling_pod_svc_key));
        assert!(!seed.objects.contains_key(&target_svc_key));
    }

    #[test]
    fn foreign_manager_configmap_namespace_and_malformed_owner_refs_survive_sanitization() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let ns_gvr = GvrSelector::core("v1", "namespaces");

        let foreign_cm = ObjectKey::namespaced(cm_gvr.clone(), "kube-public", "foreign-cm");
        let explicit_cm = ObjectKey::namespaced(cm_gvr.clone(), "apps", "my-op-cm");
        let malformed_cm = ObjectKey::namespaced(cm_gvr.clone(), "apps", "malformed-owner-cm");
        let ns_key = ObjectKey::cluster(ns_gvr.clone(), "apps");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            ns_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": "apps",
                    "uid": "ns-uid-1",
                    "managedFields": [{"manager": "explicit-op"}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            foreign_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "foreign-cm",
                    "namespace": "kube-public",
                    "uid": "cm-foreign-1",
                    "managedFields": [{"manager": "manager"}]
                },
                "data": {"k": "v"}
            }),
        ));
        prod.insert(StoredObject::new(
            explicit_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "my-op-cm",
                    "namespace": "apps",
                    "uid": "cm-explicit-1",
                    "managedFields": [{"manager": "explicit-op"}]
                },
                "data": {"k": "v"}
            }),
        ));
        prod.insert(StoredObject::new(
            malformed_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "malformed-owner-cm",
                    "namespace": "apps",
                    "uid": "cm-bad-1",
                    "ownerReferences": [{"kind": "Broken"}],
                    "managedFields": [{"manager": "explicit-op"}]
                }
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::new(),
            output_gvrs: BTreeSet::from([cm_gvr, ns_gvr]),
            status_output_gvrs: BTreeSet::new(),
            explicit_field_managers: BTreeSet::from(["explicit-op".into()]),
            target_managers: BTreeSet::from(["explicit-op".into(), "op-deploy".into()]),
            ..DiscoveredFootprint::default()
        };

        let seed = sanitize_snapshot(&prod, &footprint, &test_spec(), "apps");
        assert!(seed.objects.contains_key(&foreign_cm));
        assert!(!seed.stripped_children.contains(&foreign_cm));

        assert!(seed.objects.contains_key(&ns_key));
        assert!(!seed.stripped_children.contains(&ns_key));

        assert!(seed.objects.contains_key(&malformed_cm));
        assert!(!seed.stripped_children.contains(&malformed_cm));

        assert!(!seed.objects.contains_key(&explicit_cm));
        assert!(seed.stripped_children.contains(&explicit_cm));
        assert!(seed.manager_only_stripped.contains(&explicit_cm));
    }
}
