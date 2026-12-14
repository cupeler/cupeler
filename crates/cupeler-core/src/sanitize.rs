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
use crate::snapshot::{ClusterSnapshot, StoredObject};

/// Sanitized seed snapshot ready for direct storage pre-seeding (`kine`) and
/// shadow run execution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SanitizedSeed {
    /// Surviving objects with exact `metadata.uid` and `metadata.generation`.
    pub objects: BTreeMap<ObjectKey, StoredObject>,
    /// Controller-provisioned child objects stripped before shadow boot.
    pub stripped_children: Vec<ObjectKey>,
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
        let labels = obj.labels();
        sel.match_labels
            .iter()
            .all(|(k, v)| labels.get(k) == Some(v))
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

fn is_controller_owned_child(
    obj: &StoredObject,
    parent_uids: &BTreeSet<String>,
    footprint: &DiscoveredFootprint,
    extra_selectors: &[ChildSelector],
) -> bool {
    if matches_child_selector(obj, extra_selectors) {
        return true;
    }
    let owner_refs = obj.owner_references();
    let owns_via_ref = owner_refs.iter().any(|r| {
        parent_uids.contains(&r.uid)
            || (footprint.output_gvrs.contains(&obj.key.gvr)
                && footprint
                    .input_gvrs
                    .iter()
                    .any(|g| g.api_version() == r.api_version))
    });
    if owns_via_ref {
        return true;
    }
    if footprint.output_gvrs.contains(&obj.key.gvr) {
        let mgrs = obj.managed_field_managers();
        if !mgrs.is_empty()
            && mgrs
                .iter()
                .all(|m| footprint.field_managers.contains(m.as_str()))
        {
            return true;
        }
    }
    false
}

fn is_target_lease(obj: &StoredObject, footprint: &DiscoveredFootprint, target_ns: &str) -> bool {
    let lease_gvr = GvrSelector::new("coordination.k8s.io", "v1", "leases");
    if obj.key.gvr != lease_gvr {
        return false;
    }
    if obj.key.namespace.as_deref() != Some(target_ns) {
        return false;
    }
    let mgrs = obj.managed_field_managers();
    if mgrs.iter().any(|m| footprint.field_managers.contains(m)) {
        return true;
    }
    footprint
        .field_managers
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

    let shared_slice_gvrs: BTreeSet<GvrSelector> = spec
        .status_strip
        .iter()
        .filter(|r| r.kind == StatusStripKind::SharedSliceByField)
        .map(|r| r.gvr.clone())
        .collect();

    let mut seed = SanitizedSeed {
        external_status_replay_map,
        ..SanitizedSeed::default()
    };

    for (key, obj) in &prod.objects {
        if spec.pod_overrides.strip_leader_elect_flags
            && is_target_lease(obj, footprint, target_namespace)
        {
            seed.stripped_children.push(key.clone());
            continue;
        }

        if matches_child_selector(obj, &spec.discovery.recovery_evidence) {
            seed.recovery_evidence_keys.insert(key.clone());
            seed.objects
                .insert(key.clone(), build_recovery_evidence_shell(obj));
            continue;
        }

        if is_controller_owned_child(
            obj,
            &parent_uids,
            footprint,
            &spec.discovery.extra_child_selectors,
        ) {
            seed.stripped_children.push(key.clone());
            continue;
        }

        let mut clean = obj.clone();
        for rule in &spec.status_strip {
            if rule.gvr == key.gvr {
                apply_status_strip_rule(&mut clean.raw, rule);
            }
        }
        if footprint.status_output_gvrs.contains(&key.gvr) && !shared_slice_gvrs.contains(&key.gvr)
        {
            apply_status_strip_rule(
                &mut clean.raw,
                &StatusStripRule::whole_status(key.gvr.clone()),
            );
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
        ChildSelector, DiscoveryPolicy, ExternalStatusRule, ReplayExternalStatusPolicy, TargetRef,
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
            field_managers: BTreeSet::from(["minkgw-controller".into()]),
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
}
