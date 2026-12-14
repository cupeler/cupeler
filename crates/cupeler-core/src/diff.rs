//! Observable diffing between live production snapshots and clean-start
//! shadow snapshots.

use std::collections::BTreeSet;

use cupeler_types::{
    CupelSpec, DivergenceKind, GvrSelector, ObjectKey, ResourceDivergence, StatusStripKind,
    StatusStripRule,
};
use serde_json::{Map, Value};

use crate::canonical::canonicalize_value;
use crate::discovery::DiscoveredFootprint;
use crate::sanitize::SanitizedSeed;
use crate::snapshot::{ClusterSnapshot, StoredObject};

fn slice_at<'a>(v: &'a Value, path: &[String]) -> Option<&'a [Value]> {
    let mut cur = v;
    for seg in path {
        cur = cur.get(seg.as_str())?;
    }
    cur.as_array().map(Vec::as_slice)
}

fn owned_slice_entries(
    obj: Option<&StoredObject>,
    slice_path: &[String],
    field: &str,
    value: &str,
) -> Vec<Value> {
    let Some(obj) = obj else {
        return Vec::new();
    };
    let Some(arr) = slice_at(&obj.raw, slice_path) else {
        return Vec::new();
    };
    arr.iter()
        .filter(|item| item.get(field).and_then(Value::as_str) == Some(value))
        .map(|item| canonicalize_value(item, false))
        .collect()
}

fn canonical_whole_status(obj: Option<&StoredObject>) -> Value {
    let Some(obj) = obj else {
        return Value::Null;
    };
    let Some(status) = obj.raw.get("status") else {
        return Value::Null;
    };
    let canon = canonicalize_value(status, false);
    if canon.as_object().is_some_and(Map::is_empty) {
        Value::Null
    } else {
        canon
    }
}

fn is_noise_gvr(gvr: &GvrSelector) -> bool {
    (gvr.group == "coordination.k8s.io" && gvr.resource == "leases")
        || ((gvr.group.is_empty() || gvr.group == "events.k8s.io") && gvr.resource == "events")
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

/// Diffs production observables against clean-start shadow observables.
///
/// Compares:
/// 1. Provisioned child outputs (existence + canonical `.spec` and
///    `ownerReferences`).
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

    // 1. Compare provisioned child objects.
    let mut child_keys = BTreeSet::new();
    for key in prod.objects.keys() {
        if is_observable_child(key, shadow, seed, footprint) {
            child_keys.insert(key.clone());
        }
    }
    for key in shadow.objects.keys() {
        if is_observable_child(key, shadow, seed, footprint) {
            child_keys.insert(key.clone());
        }
    }

    for key in child_keys {
        match (prod.get(&key), shadow.get(&key)) {
            (Some(_), None) => divergences.push(ResourceDivergence {
                key,
                kind: DivergenceKind::MissingInShadow,
                detail: "child object exists in prod but was not recreated by fresh controller"
                    .into(),
            }),
            (None, Some(_)) => divergences.push(ResourceDivergence {
                key,
                kind: DivergenceKind::UnexpectedInShadow,
                detail: "fresh controller provisioned child object missing in prod".into(),
            }),
            (Some(p), Some(s)) => {
                let p_spec = p
                    .raw
                    .get("spec")
                    .map_or(Value::Null, |v| canonicalize_value(v, true));
                let s_spec = s
                    .raw
                    .get("spec")
                    .map_or(Value::Null, |v| canonicalize_value(v, true));
                let p_meta = canonicalize_value(&p.raw["metadata"], true);
                let s_meta = canonicalize_value(&s.raw["metadata"], true);
                if p_spec != s_spec || p_meta["ownerReferences"] != s_meta["ownerReferences"] {
                    divergences.push(ResourceDivergence {
                        key,
                        kind: DivergenceKind::SpecMismatch,
                        detail: "provisioned child spec or ownerReferences differ between prod and shadow".into(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    // 2. Compare controller-owned `.status` on non-child input objects.
    let mut all_status_keys = BTreeSet::new();
    for key in prod.objects.keys().chain(shadow.objects.keys()) {
        if !is_observable_child(key, shadow, seed, footprint) {
            all_status_keys.insert(key.clone());
        }
    }

    let shared_rules_by_gvr: BTreeSet<GvrSelector> = spec
        .status_strip
        .iter()
        .filter(|r| r.kind == StatusStripKind::SharedSliceByField)
        .map(|r| r.gvr.clone())
        .collect();

    for key in all_status_keys {
        let prod_obj = prod.get(&key);
        let shadow_obj = shadow.get(&key);

        let matching_rules: Vec<&StatusStripRule> = spec
            .status_strip
            .iter()
            .filter(|r| r.gvr == key.gvr)
            .collect();

        if !matching_rules.is_empty() {
            let mut matched = false;
            for rule in matching_rules {
                match rule.kind {
                    StatusStripKind::WholeStatus => {
                        if canonical_whole_status(prod_obj) != canonical_whole_status(shadow_obj) {
                            matched = true;
                        }
                    }
                    StatusStripKind::SharedSliceByField => {
                        let (Some(field), Some(value)) = (&rule.field, &rule.value) else {
                            continue;
                        };
                        let p_entries =
                            owned_slice_entries(prod_obj, &rule.slice_path, field, value);
                        let s_entries =
                            owned_slice_entries(shadow_obj, &rule.slice_path, field, value);
                        if p_entries != s_entries {
                            matched = true;
                        }
                    }
                }
            }
            if matched {
                divergences.push(ResourceDivergence {
                    key,
                    kind: DivergenceKind::StatusMismatch,
                    detail: "controller-owned status differs between prod and shadow".into(),
                });
            }
        } else if footprint.status_output_gvrs.contains(&key.gvr)
            && !shared_rules_by_gvr.contains(&key.gvr)
            && canonical_whole_status(prod_obj) != canonical_whole_status(shadow_obj)
        {
            divergences.push(ResourceDivergence {
                key,
                kind: DivergenceKind::StatusMismatch,
                detail: "controller-owned status differs between prod and shadow".into(),
            });
        }
    }

    divergences
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{AssayMode, DiscoveryPolicy, TargetRef};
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
            field_managers: BTreeSet::from(["op".into()]),
        };
        let seed = SanitizedSeed {
            stripped_children: vec![orphan_key.clone(), spec_key.clone()],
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
        assert!(
            divs.iter()
                .any(|d| d.key == route_key && d.kind == DivergenceKind::StatusMismatch)
        );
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
            field_managers: BTreeSet::new(),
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
}
