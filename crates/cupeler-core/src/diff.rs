//! Observable diffing between live production snapshots and clean-start
//! shadow snapshots.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{CupelSpec, DivergenceKind, ObjectKey, ResourceDivergence, StatusStripKind};
use serde_json::{Map, Value};

use crate::canonical::{canonicalize_child_object, canonicalize_status};
use crate::discovery::DiscoveredFootprint;
use crate::ownership::{StatusOwnership, get_path, is_noise_gvr};
use crate::sanitize::SanitizedSeed;
use crate::snapshot::{ClusterSnapshot, StoredObject};

fn slice_at<'a>(v: &'a Value, path: &[String]) -> Option<&'a [Value]> {
    get_path(v, path)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
}

fn owned_slice_entries(
    obj: Option<&StoredObject>,
    slice_path: &[String],
    field: &str,
    value: &str,
    extra_volatile_status_keys: &[String],
) -> Vec<Value> {
    let Some(obj) = obj else {
        return Vec::new();
    };
    let Some(arr) = slice_at(&obj.raw, slice_path) else {
        return Vec::new();
    };
    arr.iter()
        .filter(|item| item.get(field).and_then(Value::as_str) == Some(value))
        .map(|item| canonicalize_status(item, extra_volatile_status_keys))
        .collect()
}

fn canonical_whole_status(
    obj: Option<&StoredObject>,
    extra_volatile_status_keys: &[String],
) -> Value {
    let Some(obj) = obj else {
        return Value::Null;
    };
    let Some(status) = obj.raw.get("status") else {
        return Value::Null;
    };
    let canon = canonicalize_status(status, extra_volatile_status_keys);
    if canon.as_object().is_some_and(Map::is_empty) {
        Value::Null
    } else {
        canon
    }
}

fn is_observable_child(
    key: &ObjectKey,
    shadow: &ClusterSnapshot,
    seed: &SanitizedSeed,
    footprint: &DiscoveredFootprint,
) -> bool {
    if is_noise_gvr(&key.gvr) {
        return false;
    }
    seed.stripped_children.contains(key)
        || seed.recovery_evidence_keys.contains(key)
        || (!seed.objects.contains_key(key)
            && shadow.objects.contains_key(key)
            && footprint.output_gvrs.contains(&key.gvr))
        || (footprint.output_gvrs.contains(&key.gvr) && !footprint.input_gvrs.contains(&key.gvr))
}

fn build_uid_map(prod: &ClusterSnapshot, shadow: &ClusterSnapshot) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (key, prod_obj) in &prod.objects {
        if let (Some(p_uid), Some(s_uid)) =
            (prod_obj.uid(), shadow.get(key).and_then(StoredObject::uid))
        {
            map.insert(s_uid.to_string(), p_uid.to_string());
        }
    }
    map
}

/// Diffs production observables against clean-start shadow observables.
///
/// Compares:
/// 1. Provisioned child outputs (existence + whole canonical object excluding
///    `.status`, server-allocated network/port fields, intermediate UID links,
///    and user-configured `spec.diff.ignore_paths`).
/// 2. Controller-owned `.status` on input resources (either whole `.status` or
///    specific shared slices defined in `spec.status_strip`).
#[must_use]
pub fn diff_observables(
    prod: &ClusterSnapshot,
    shadow: &ClusterSnapshot,
    seed: &SanitizedSeed,
    footprint: &DiscoveredFootprint,
    spec: &CupelSpec,
) -> Vec<ResourceDivergence> {
    let mut divergences = Vec::new();
    let shadow_to_prod_uid = build_uid_map(prod, shadow);
    let empty_uid_map = BTreeMap::new();
    let status_ownership = StatusOwnership::new(spec, footprint);
    let extra_status_keys = &spec.diff.extra_volatile_status_keys;

    // 1. Compare provisioned child objects.
    let mut child_keys = BTreeSet::new();
    for key in prod.objects.keys().chain(shadow.objects.keys()) {
        if is_observable_child(key, shadow, seed, footprint) {
            child_keys.insert(key.clone());
        }
    }

    for key in &child_keys {
        match (prod.get(key), shadow.get(key)) {
            (Some(_), None) => divergences.push(ResourceDivergence {
                key: key.clone(),
                kind: DivergenceKind::MissingInShadow,
                detail: "child object exists in prod but was not recreated by fresh controller"
                    .into(),
                mismatched_status_rules: Vec::new(),
            }),
            (None, Some(_)) => divergences.push(ResourceDivergence {
                key: key.clone(),
                kind: DivergenceKind::UnexpectedInShadow,
                detail: "fresh controller provisioned child object missing in prod".into(),
                mismatched_status_rules: Vec::new(),
            }),
            (Some(p), Some(s)) => {
                let p_canon = canonicalize_child_object(p, &empty_uid_map, &spec.diff.ignore_paths);
                let s_canon =
                    canonicalize_child_object(s, &shadow_to_prod_uid, &spec.diff.ignore_paths);
                if p_canon != s_canon {
                    divergences.push(ResourceDivergence {
                        key: key.clone(),
                        kind: DivergenceKind::SpecMismatch,
                        detail: "provisioned child object differs between prod and shadow".into(),
                        mismatched_status_rules: Vec::new(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    // 2. Compare controller-owned `.status` on non-child input objects.
    let mut all_status_keys = BTreeSet::new();
    for key in prod.objects.keys().chain(shadow.objects.keys()) {
        if !child_keys.contains(key) && !is_noise_gvr(&key.gvr) {
            all_status_keys.insert(key.clone());
        }
    }

    for key in all_status_keys {
        let prod_obj = prod.get(&key);
        let shadow_obj = shadow.get(&key);

        let rules = status_ownership.rules_for(&key.gvr);
        if rules.is_empty() {
            continue;
        }
        let mut mismatched_status_rules = Vec::new();
        for rule in rules {
            match rule.kind {
                StatusStripKind::WholeStatus => {
                    if canonical_whole_status(prod_obj, extra_status_keys)
                        != canonical_whole_status(shadow_obj, extra_status_keys)
                    {
                        mismatched_status_rules.push(rule.clone());
                    }
                }
                StatusStripKind::SharedSliceByField => {
                    let (Some(field), Some(value)) = (&rule.field, &rule.value) else {
                        continue;
                    };
                    let p_entries = owned_slice_entries(
                        prod_obj,
                        &rule.slice_path,
                        field,
                        value,
                        extra_status_keys,
                    );
                    let s_entries = owned_slice_entries(
                        shadow_obj,
                        &rule.slice_path,
                        field,
                        value,
                        extra_status_keys,
                    );
                    if p_entries != s_entries {
                        mismatched_status_rules.push(rule.clone());
                    }
                }
            }
        }
        if !mismatched_status_rules.is_empty() {
            let reported_rules = if spec.status_strip.iter().any(|r| r.gvr == key.gvr) {
                mismatched_status_rules
            } else {
                Vec::new()
            };
            divergences.push(ResourceDivergence {
                key,
                kind: DivergenceKind::StatusMismatch,
                detail: "controller-owned status differs between prod and shadow".into(),
                mismatched_status_rules: reported_rules,
            });
        }
    }

    divergences
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{
        AssayMode, DiffPolicy, DiscoveryPolicy, GvrSelector, IgnorePathRule, StatusStripRule,
        TargetRef,
    };
    use serde_json::json;

    fn base_spec() -> CupelSpec {
        CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "op".into(),
                namespace: None,
            },
            mode: AssayMode::Audit,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: DiscoveryPolicy::default(),
            status_strip: vec![StatusStripRule::shared_slice_by_field(
                GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
                vec!["status".into(), "parents".into()],
                "controllerName",
                "minkgw.io/gw",
            )],
            replay_external_status: Default::default(),
            pod_overrides: Default::default(),
            sandbox: Default::default(),
            diff: DiffPolicy::default(),
            remediation: Default::default(),
        }
    }

    #[test]
    fn detects_leftover_shared_status_orphaned_child_and_spec_mismatch() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let svc_gvr = GvrSelector::core("v1", "services");
        let route_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "r");
        let orphan_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "leaked");
        let spec_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "gw-svc");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps"},
                "status": {"parents": [
                    {"controllerName": "minkgw.io/gw", "accepted": true},
                    {"controllerName": "other.io/gw", "accepted": true}
                ]}
            }),
        ));
        prod.insert(StoredObject::new(
            orphan_key.clone(),
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "leaked", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
        ));
        prod.insert(StoredObject::new(
            spec_key.clone(),
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
        ));

        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps"},
                "status": {"parents": [
                    {"controllerName": "other.io/gw", "accepted": false}
                ]}
            }),
        ));
        shadow.insert(StoredObject::new(
            spec_key.clone(),
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "LoadBalancer"}}),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([route_gvr.clone()]),
            output_gvrs: BTreeSet::from([svc_gvr]),
            status_output_gvrs: BTreeSet::from([route_gvr]),
            explicit_field_managers: BTreeSet::from(["op".into()]),
            ..DiscoveredFootprint::default()
        };
        let seed = SanitizedSeed {
            stripped_children: BTreeSet::from([orphan_key.clone(), spec_key.clone()]),
            ..SanitizedSeed::default()
        };

        let divs = diff_observables(&prod, &shadow, &seed, &footprint, &base_spec());
        assert_eq!(divs.len(), 3);
        assert!(
            divs.iter()
                .any(|d| d.key == orphan_key && d.kind == DivergenceKind::MissingInShadow)
        );
        assert!(
            divs.iter()
                .any(|d| d.key == spec_key && d.kind == DivergenceKind::SpecMismatch)
        );
        let status_div = divs
            .iter()
            .find(|d| d.key == route_key && d.kind == DivergenceKind::StatusMismatch)
            .expect("status divergence");
        assert_eq!(status_div.mismatched_status_rules, base_spec().status_strip);
    }

    #[test]
    fn diff_records_only_mismatched_shared_slice_rules_on_same_gvr() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let route_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "r");

        let rule_a = StatusStripRule::shared_slice_by_field(
            route_gvr.clone(),
            vec!["status".into(), "parents".into()],
            "controllerName",
            "minkgw.io/a",
        );
        let rule_b = StatusStripRule::shared_slice_by_field(
            route_gvr.clone(),
            vec!["status".into(), "parents".into()],
            "controllerName",
            "minkgw.io/b",
        );

        let mut spec = base_spec();
        spec.status_strip = vec![rule_a, rule_b.clone()];

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps"},
                "status": {"parents": [
                    {"controllerName": "minkgw.io/a", "accepted": true},
                    {"controllerName": "minkgw.io/b", "accepted": true}
                ]}
            }),
        ));

        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps"},
                "status": {"parents": [
                    {"controllerName": "minkgw.io/a", "accepted": true}
                ]}
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([route_gvr.clone()]),
            output_gvrs: BTreeSet::new(),
            status_output_gvrs: BTreeSet::from([route_gvr]),
            ..DiscoveredFootprint::default()
        };

        let divs = diff_observables(&prod, &shadow, &SanitizedSeed::default(), &footprint, &spec);
        assert_eq!(divs.len(), 1);
        assert_eq!(divs[0].key, route_key);
        assert_eq!(divs[0].kind, DivergenceKind::StatusMismatch);
        assert_eq!(divs[0].mismatched_status_rules, vec![rule_b]);
    }

    #[test]
    fn ignores_sibling_controller_differences_on_shared_status() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let route_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "r");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps"},
                "status": {"parents": [
                    {"controllerName": "minkgw.io/gw", "accepted": true},
                    {"controllerName": "other.io/gw", "accepted": true}
                ]}
            }),
        ));

        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
            route_key,
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps"},
                "status": {"parents": [
                    {"controllerName": "minkgw.io/gw", "accepted": true},
                    {"controllerName": "other.io/gw", "accepted": false}
                ]}
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([route_gvr.clone()]),
            output_gvrs: BTreeSet::new(),
            status_output_gvrs: BTreeSet::from([route_gvr]),
            ..DiscoveredFootprint::default()
        };

        let divs = diff_observables(
            &prod,
            &shadow,
            &SanitizedSeed::default(),
            &footprint,
            &base_spec(),
        );
        assert!(divs.is_empty());
    }

    #[test]
    fn detects_child_configmap_data_drift_and_preserves_data_resource_version() {
        let parent_gvr = GvrSelector::new("apps", "v1", "deployments");
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let drifted_cm = ObjectKey::namespaced(cm_gvr.clone(), "apps", "cfg-drift");
        let equal_cm = ObjectKey::namespaced(cm_gvr.clone(), "apps", "cfg-same");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            drifted_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cfg-drift", "namespace": "apps", "resourceVersion": "10"},
                "data": {"app": "v1", "resourceVersion": "keep-a"}
            }),
        ));
        prod.insert(StoredObject::new(
            equal_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cfg-same", "namespace": "apps", "resourceVersion": "11"},
                "data": {"resourceVersion": "keep-same"}
            }),
        ));

        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
            drifted_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cfg-drift", "namespace": "apps", "resourceVersion": "99"},
                "data": {"app": "v1", "resourceVersion": "keep-b"}
            }),
        ));
        shadow.insert(StoredObject::new(
            equal_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cfg-same", "namespace": "apps", "resourceVersion": "88"},
                "data": {"resourceVersion": "keep-same"}
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([parent_gvr]),
            output_gvrs: BTreeSet::from([cm_gvr]),
            ..DiscoveredFootprint::default()
        };
        let seed = SanitizedSeed {
            stripped_children: BTreeSet::from([drifted_cm.clone(), equal_cm]),
            ..SanitizedSeed::default()
        };

        let divs = diff_observables(&prod, &shadow, &seed, &footprint, &base_spec());
        assert_eq!(divs.len(), 1);
        assert_eq!(divs[0].key, drifted_cm);
        assert_eq!(divs[0].kind, DivergenceKind::SpecMismatch);
    }

    #[test]
    fn ignores_service_server_allocated_fields_intermediate_uids_and_ignore_paths() {
        let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
        let svc_gvr = GvrSelector::core("v1", "services");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");

        let svc_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "gw-svc");
        let dep_key = ObjectKey::namespaced(dep_gvr.clone(), "infra", "gw-dep");
        let rs_key = ObjectKey::namespaced(rs_gvr.clone(), "infra", "gw-rs");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "gw-svc",
                    "namespace": "infra",
                    "uid": "svc-prod-uid",
                    "annotations": {"custom/ts": "prod-only"}
                },
                "spec": {
                    "type": "LoadBalancer",
                    "clusterIP": "10.96.0.10",
                    "clusterIPs": ["10.96.0.10"],
                    "ports": [{"port": 80, "nodePort": 30080}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "gw-dep", "namespace": "infra", "uid": "dep-prod-uid"},
                "spec": {"replicas": 1}
            }),
        ));
        prod.insert(StoredObject::new(
            rs_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "gw-rs",
                    "namespace": "infra",
                    "uid": "rs-prod-uid",
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "gw-dep",
                        "uid": "dep-prod-uid",
                        "controller": true
                    }]
                },
                "spec": {"replicas": 1}
            }),
        ));

        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "gw-svc",
                    "namespace": "infra",
                    "uid": "svc-shadow-uid",
                    "annotations": {"custom/ts": "shadow-only"}
                },
                "spec": {
                    "type": "LoadBalancer",
                    "clusterIP": "10.96.55.99",
                    "clusterIPs": ["10.96.55.99"],
                    "ports": [{"port": 80, "nodePort": 31999}]
                }
            }),
        ));
        shadow.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "gw-dep", "namespace": "infra", "uid": "dep-shadow-uid"},
                "spec": {"replicas": 1}
            }),
        ));
        shadow.insert(StoredObject::new(
            rs_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "gw-rs",
                    "namespace": "infra",
                    "uid": "rs-shadow-uid",
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "gw-dep",
                        "uid": "dep-shadow-uid",
                        "controller": true
                    }]
                },
                "spec": {"replicas": 1}
            }),
        ));

        let mut spec = base_spec();
        spec.diff.ignore_paths.push(IgnorePathRule {
            gvr: Some(svc_gvr.clone()),
            path: vec!["metadata".into(), "annotations".into(), "custom/ts".into()],
        });

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([gw_gvr]),
            output_gvrs: BTreeSet::from([svc_gvr, dep_gvr, rs_gvr]),
            ..DiscoveredFootprint::default()
        };
        let seed = SanitizedSeed {
            stripped_children: BTreeSet::from([svc_key, dep_key, rs_key]),
            ..SanitizedSeed::default()
        };

        let divs = diff_observables(&prod, &shadow, &seed, &footprint, &spec);
        assert!(divs.is_empty(), "expected zero drift, got: {divs:?}");
    }
}
