//! Observable diffing between live production snapshots and clean-start
//! shadow snapshots.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{CupelSpec, DivergenceKind, GvrSelector, ObjectKey, ResourceDivergence};
use serde_json::Value;

use crate::canonical::{canonicalize_child_object_with_parsed_rules, remove_path};
use crate::discovery::DiscoveredFootprint;
use crate::ownership::{
    ParsedIgnorePathRule, StatusOwnership, get_managed_path, is_allowed_root_input_comanaged_path,
    is_noise_gvr, is_protected_identity_path, is_root_input_object, match_ignore_path,
    observe_shadow_writes, parse_ignore_rules, remove_ignored_path,
};
use crate::remediate::orphans_left_in_place;
use crate::sanitize::SanitizedSeed;
use crate::snapshot::{ClusterSnapshot, FieldPathSegment, StoredObject};

fn masked_managed_value<'a>(
    obj: Option<&'a StoredObject>,
    path: &[FieldPathSegment],
    gvr: &GvrSelector,
    ignore_rules: &[ParsedIgnorePathRule],
) -> Option<Cow<'a, Value>> {
    let val = obj.and_then(|o| get_managed_path(&o.raw, path))?;
    let mut masked: Option<Value> = None;
    for rule in ignore_rules {
        if rule.applies_to(gvr)
            && let Some(rem) = match_ignore_path(path, &rule.steps)
            && !rem.is_empty()
        {
            let cloned = masked.get_or_insert_with(|| val.clone());
            remove_ignored_path(cloned, rem);
        }
    }
    Some(match masked {
        Some(owned) => Cow::Owned(owned),
        None => Cow::Borrowed(val),
    })
}

/// Returns `true` when `raw` is a `v1` `ServiceAccount` synthesized solely for
/// scratch `kube-apiserver` Pod admission (`cupeler.org/scratch-synthesized: "true"`)
/// that has not been touched by any non-reserved field manager.
#[must_use]
pub fn is_untouched_scratch_synthesized_sa(raw: &Value) -> bool {
    let is_sa = raw.get("kind").and_then(Value::as_str) == Some("ServiceAccount")
        && raw
            .get("apiVersion")
            .and_then(Value::as_str)
            .is_none_or(|v| v == "v1");
    if !is_sa {
        return false;
    }
    let is_synthesized = raw
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(cupeler_types::SCRATCH_SYNTHESIZED_ANNOTATION))
        .and_then(Value::as_str)
        == Some("true");
    if !is_synthesized {
        return false;
    }
    let has_non_reserved_writer = raw
        .get("metadata")
        .and_then(|m| m.get("managedFields"))
        .and_then(Value::as_array)
        .is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry
                    .get("manager")
                    .and_then(Value::as_str)
                    .is_some_and(|mgr| !crate::discovery::is_reserved_system_manager(mgr))
            })
        });
    !has_non_reserved_writer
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
            && shadow.objects.get(key).is_some_and(|obj| {
                !(key.gvr == GvrSelector::core("v1", "serviceaccounts")
                    && is_untouched_scratch_synthesized_sa(&obj.raw))
            })
            && footprint.allows_create(key))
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

/// Ignores the owner references of two canonicalized objects if they only differ
/// in ways that no restart can fix while the owners in `left_uids` stay in
/// production: it cannot remove the references to them, or make another owner
/// the controller while one of them still is.
fn ignore_owners_left_in_place(prod: &mut Value, shadow: &mut Value, left_uids: &BTreeSet<&str>) {
    fn owners(object: &Value) -> &[Value] {
        let owners = object.pointer("/metadata/ownerReferences");
        owners.and_then(Value::as_array).map_or(&[], Vec::as_slice)
    }
    let (left, others): (Vec<_>, Vec<_>) = owners(prod).iter().partition(|owner| {
        let uid = owner["uid"].as_str();
        uid.is_some_and(|uid| left_uids.contains(uid))
    });
    let is_controlled = left.iter().any(|owner| owner["controller"] == true);
    if !left.is_empty() && (is_controlled || others.into_iter().eq(owners(shadow))) {
        for object in [prod, shadow] {
            remove_path(object, &["metadata", "ownerReferences"]);
        }
    }
}

/// Diffs production observables against clean-start shadow observables.
///
/// Compares:
/// 1. Provisioned child outputs (existence + whole canonical object excluding
///    `.status`, server-allocated network/port fields, intermediate UID links,
///    built-in/non-target stamped metadata, references to leftover owners that
///    remediation leaves in place, and `spec.diff.ignorePaths`), plus
///    target-owned non-status fields on surviving co-managed objects (for
///    example labels patched onto a ReplicaSet-owned `Pod` or shared `Service`,
///    including object-local paths mutated by separate in-scope shadow writers).
/// 2. Controller-owned `.status` on input resources (either whole `.status` or
///    specific shared slices defined in `spec.statusStrip`).
#[must_use]
pub fn diff_observables(
    prod: &ClusterSnapshot,
    shadow: &ClusterSnapshot,
    seed: &SanitizedSeed,
    footprint: &DiscoveredFootprint,
    spec: &CupelSpec,
) -> Vec<ResourceDivergence> {
    let evidence = observe_shadow_writes(seed, shadow, footprint);
    diff_observables_with_shadow_writes(
        prod,
        shadow,
        seed,
        footprint,
        spec,
        &evidence.changed_comanaged_paths,
    )
}

/// Diffs production observables against clean-start shadow observables using
/// pre-computed object-local `shadow_changed_paths` from [`observe_shadow_writes`]
/// so callers that already inspected shadow writes avoid scanning twice.
#[must_use]
pub fn diff_observables_with_shadow_writes(
    prod: &ClusterSnapshot,
    shadow: &ClusterSnapshot,
    seed: &SanitizedSeed,
    footprint: &DiscoveredFootprint,
    spec: &CupelSpec,
    shadow_changed_paths: &BTreeMap<ObjectKey, BTreeSet<Vec<FieldPathSegment>>>,
) -> Vec<ResourceDivergence> {
    let mut divergences = Vec::new();
    let shadow_to_prod_uid = build_uid_map(prod, shadow);
    let empty_uid_map = BTreeMap::new();
    let status_ownership = StatusOwnership::new(spec, footprint);
    let extra_status_keys = &spec.diff.extra_volatile_status_keys;
    let child_target_managers: BTreeSet<String> = footprint
        .target_managers
        .iter()
        .chain(&footprint.confirmed_field_managers)
        .cloned()
        .collect();
    let target_mgrs = (!child_target_managers.is_empty()).then_some(&child_target_managers);
    let parsed_ignore_rules = parse_ignore_rules(&spec.diff.ignore_paths);

    // 1. Compare provisioned child objects.
    let mut child_keys = BTreeSet::new();
    for key in prod.objects.keys().chain(shadow.objects.keys()) {
        if is_observable_child(key, shadow, seed, footprint) {
            child_keys.insert(key.clone());
        }
    }

    let orphans = child_keys
        .iter()
        .filter(|key| prod.get(key).is_some() && shadow.get(key).is_none());
    let left_uids: BTreeSet<&str> = orphans_left_in_place(orphans, seed, prod, footprint)
        .into_iter()
        .filter_map(|key| prod.get(key)?.uid())
        .collect();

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
                let mut p_canon = canonicalize_child_object_with_parsed_rules(
                    p,
                    &empty_uid_map,
                    &parsed_ignore_rules,
                    target_mgrs,
                );
                let mut s_canon = canonicalize_child_object_with_parsed_rules(
                    s,
                    &shadow_to_prod_uid,
                    &parsed_ignore_rules,
                    target_mgrs,
                );
                if !left_uids.is_empty() {
                    ignore_owners_left_in_place(&mut p_canon, &mut s_canon, &left_uids);
                }
                if p_canon != s_canon {
                    if seed.recovery_evidence_keys.contains(key)
                        && let Some(seed_shell) = seed.objects.get(key)
                        && crate::canonical::canonicalize_value(&s.raw, true)
                            == crate::canonical::canonicalize_value(&seed_shell.raw, true)
                        && !s
                            .managers()
                            .any(|m| !crate::discovery::is_reserved_system_manager(m))
                    {
                        divergences.push(ResourceDivergence {
                            key: key.clone(),
                            kind: DivergenceKind::MissingInShadow,
                            detail: "recovery-evidence object exists in prod but was not reconciled by fresh controller".into(),
                            mismatched_status_rules: Vec::new(),
                        });
                    } else {
                        divergences.push(ResourceDivergence {
                            key: key.clone(),
                            kind: DivergenceKind::SpecMismatch,
                            detail: "provisioned child object differs between prod and shadow"
                                .into(),
                            mismatched_status_rules: Vec::new(),
                        });
                    }
                }
            }
            (None, None) => {}
        }
    }

    let all_input_uids = footprint.collect_input_uids(prod);

    // 1a. Detect seeded non-child input existence mismatches (for example a stuck
    //     terminating input in prod whose finalizer was completed & deleted in shadow).
    let all_non_child_keys: BTreeSet<ObjectKey> = prod
        .objects
        .keys()
        .chain(shadow.objects.keys())
        .filter(|key| !child_keys.contains(*key) && !is_noise_gvr(&key.gvr))
        .cloned()
        .collect();
    let mut existence_diverged_keys = BTreeSet::new();
    for key in &all_non_child_keys {
        if footprint.allows_any(key)
            && seed.objects.contains_key(key)
            && prod.get(key).is_some() != shadow.get(key).is_some()
        {
            existence_diverged_keys.insert(key.clone());
            let detail = if prod.get(key).is_some() {
                "seeded input object was finalized and deleted by fresh controller but remains present in prod"
            } else {
                "seeded input object is present in shadow but missing in prod"
            };
            divergences.push(ResourceDivergence {
                key: key.clone(),
                kind: DivergenceKind::UnexpectedInShadow,
                detail: detail.into(),
                mismatched_status_rules: Vec::new(),
            });
        }
    }

    // 1b. Compare target-owned non-status fields on surviving co-managed objects
    //     (either unambiguously pre-stripped paths, or paths confirmed manager actually
    //     mutated inside the scratch shadow relative to the boot seed).
    let check_comanaged_mgrs =
        footprint.has_confirmed_managers() || !footprint.target_managers.is_empty();
    for key in &all_non_child_keys {
        if existence_diverged_keys.contains(key) {
            continue;
        }
        let mut paths: BTreeSet<Vec<FieldPathSegment>> = seed
            .comanaged_field_paths
            .get(key)
            .cloned()
            .unwrap_or_default();
        if footprint.allows_output(key) {
            if let Some(observed_paths) = shadow_changed_paths.get(key) {
                paths.extend(observed_paths.iter().cloned());
            }
            if check_comanaged_mgrs {
                let is_root_input = prod.get(key).or_else(|| shadow.get(key)).is_some_and(|o| {
                    is_root_input_object(
                        o,
                        &all_input_uids,
                        footprint,
                        &spec.discovery.extra_child_selectors,
                    )
                });
                for obj in [prod.get(key), shadow.get(key)].into_iter().flatten() {
                    for (mgr, path) in obj.managed_non_status_field_paths() {
                        if !is_protected_identity_path(&path)
                            && footprint.matches_unambiguous_comanaged_manager(&mgr)
                            && (!is_root_input || is_allowed_root_input_comanaged_path(&path))
                        {
                            paths.insert(path);
                        }
                    }
                }
            }
        }
        if paths.is_empty() {
            continue;
        }
        paths.retain(|path| {
            !parsed_ignore_rules.iter().any(|rule| {
                rule.applies_to(&key.gvr) && match_ignore_path(path, &rule.steps) == Some(&[])
            })
        });
        if !paths.is_empty()
            && paths.iter().any(|path| {
                masked_managed_value(prod.get(key), path, &key.gvr, &parsed_ignore_rules)
                    != masked_managed_value(shadow.get(key), path, &key.gvr, &parsed_ignore_rules)
            })
        {
            divergences.push(ResourceDivergence {
                key: key.clone(),
                kind: DivergenceKind::SpecMismatch,
                detail: "target-owned fields on co-managed object differ between prod and shadow"
                    .into(),
                mismatched_status_rules: Vec::new(),
            });
        }
    }

    // 2. Compare controller-owned `.status` on non-child input objects.
    let mut all_status_keys = BTreeSet::new();
    for key in &all_non_child_keys {
        if !existence_diverged_keys.contains(key) && footprint.allows_status_output(key) {
            all_status_keys.insert(key.clone());
        }
    }

    for key in all_status_keys {
        let prod_obj = prod.get(&key);
        let shadow_obj = shadow.get(&key);

        let mismatched_status_rules =
            status_ownership.diff_status(prod_obj, shadow_obj, &key.gvr, extra_status_keys);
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

    #[test]
    fn builtin_controller_children_and_revisions_do_not_trigger_drift() {
        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");
        let pod_gvr = GvrSelector::core("v1", "pods");

        let myapp_key = ObjectKey::namespaced(myapp_gvr.clone(), "apps", "web");
        let dep_key = ObjectKey::namespaced(dep_gvr.clone(), "apps", "web-dep");
        let rs_key = ObjectKey::namespaced(rs_gvr.clone(), "apps", "web-dep-rs");
        let pod_key = ObjectKey::namespaced(pod_gvr.clone(), "apps", "web-dep-pod");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            myapp_key.clone(),
            json!({"apiVersion": "example.io/v1", "kind": "MyApp", "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1"}}),
        ));
        prod.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps",
                    "uid": "dep-1",
                    "annotations": {"deployment.kubernetes.io/revision": "3"},
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "myapp-op"}]
                },
                "spec": {"replicas": 1}
            }),
        ));
        prod.insert(StoredObject::new(
            rs_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "web-dep-rs",
                    "namespace": "apps",
                    "uid": "rs-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web-dep", "uid": "dep-1", "controller": true}],
                    "managedFields": [{"manager": "kube-controller-manager"}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-dep-pod",
                    "namespace": "apps",
                    "uid": "pod-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-dep-rs", "uid": "rs-1", "controller": true}],
                    "managedFields": [{"manager": "kube-controller-manager"}]
                }
            }),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "myapp-op".into(),
            namespace: "apps".into(),
            service_account: "myapp-sa".into(),
            served_versions: BTreeMap::from([(
                ("example.io".into(), "myapps".into()),
                "v1".into(),
            )]),
            rbac_rules: vec![
                crate::discovery::RbacRule {
                    api_groups: vec!["example.io".into()],
                    resources: vec!["myapps".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["apps".into()],
                    resources: vec!["deployments".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "delete".into(),
                    ],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["apps".into()],
                    resources: vec!["replicasets".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["pods".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let spec = base_spec();
        let footprint = crate::discovery::discover_footprint(&target, &spec);
        let seed = crate::sanitize::sanitize_snapshot(&prod, &footprint, &spec);

        // Shadow recreates only MyApp (seeded) + Deployment (without kube-controller-manager revision annotation).
        let mut shadow = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        shadow.insert(StoredObject::new(
            dep_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps",
                    "uid": "shadow-dep-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "myapp-op"}]
                },
                "spec": {"replicas": 1}
            }),
        ));

        let divs = diff_observables(&prod, &shadow, &seed, &footprint, &spec);
        assert!(divs.is_empty(), "expected zero drift, got: {divs:?}");
        assert!(seed.objects.contains_key(&rs_key));
        assert!(seed.objects.contains_key(&pod_key));
    }

    #[test]
    fn comanaged_pod_fields_diff_as_spec_mismatch_and_converge_when_reapplied() {
        let pod_gvr = GvrSelector::core("v1", "pods");
        let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");

        let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");
        let rs_key = ObjectKey::namespaced(rs_gvr, "apps", "web-dep-rs");
        let pod_key = ObjectKey::namespaced(pod_gvr.clone(), "apps", "web-dep-pod");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            dep_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web-dep", "namespace": "apps", "uid": "dep-1"}
            }),
        ));
        prod.insert(StoredObject::new(
            rs_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "web-dep-rs",
                    "namespace": "apps",
                    "uid": "rs-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web-dep", "uid": "dep-1", "controller": true}],
                    "managedFields": [{"manager": "kube-controller-manager"}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-dep-pod",
                    "namespace": "apps",
                    "uid": "pod-1",
                    "labels": {"pod-template-hash": "abc", "role": "active"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-dep-rs", "uid": "rs-1", "controller": true}],
                    "managedFields": [
                        {"manager": "kube-controller-manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:pod-template-hash": {}}}}},
                        {"manager": "myapp-controller-manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:role": {}}}}}
                    ]
                }
            }),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "myapp-controller-manager".into(),
            namespace: "apps".into(),
            service_account: "myapp-controller-manager".into(),
            container_name: "manager".into(),
            rbac_rules: vec![
                crate::discovery::RbacRule {
                    api_groups: vec!["apps".into()],
                    resources: vec!["replicasets".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["pods".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "patch".into(),
                        "delete".into(),
                    ],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let spec = base_spec();
        let mut footprint = crate::discovery::discover_footprint(&target, &spec);
        footprint.add_confirmed_managers(["myapp-controller-manager"]);
        let seed = crate::sanitize::sanitize_snapshot(&prod, &footprint, &spec);
        assert!(seed.objects.contains_key(&pod_key));
        assert!(!seed.stripped_children.contains(&pod_key));
        assert_eq!(seed.objects[&pod_key].label("role"), None);

        // If shadow does not re-patch `role`, diff reports SpecMismatch (never MissingInShadow).
        let shadow_missing_label = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        let divs = diff_observables(&prod, &shadow_missing_label, &seed, &footprint, &spec);
        assert_eq!(divs.len(), 1);
        assert_eq!(divs[0].key, pod_key);
        assert_eq!(divs[0].kind, DivergenceKind::SpecMismatch);

        // Once shadow patches `role: active`, observables converge completely.
        let mut shadow_matched = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        shadow_matched.insert(StoredObject::new(
            pod_key,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-dep-pod",
                    "namespace": "apps",
                    "uid": "pod-1",
                    "labels": {"pod-template-hash": "abc", "role": "active"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-dep-rs", "uid": "rs-1", "controller": true}],
                    "managedFields": [
                        {"manager": "kube-controller-manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:pod-template-hash": {}}}}},
                        {"manager": "myapp-controller-manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:role": {}}}}}
                    ]
                }
            }),
        ));
        assert!(diff_observables(&prod, &shadow_matched, &seed, &footprint, &spec).is_empty());
    }

    #[test]
    fn comanaged_sidecar_container_image_converges_and_detects_drift() {
        let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");
        let pod_gvr = GvrSelector::core("v1", "pods");
        let pod_key = ObjectKey::namespaced(pod_gvr, "apps", "web-dep-pod");
        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            ObjectKey::namespaced(rs_gvr, "apps", "web-dep-rs"),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {"name": "web-dep-rs", "namespace": "apps", "uid": "rs-1"}
            }),
        ));
        prod.insert(StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-dep-pod",
                    "namespace": "apps",
                    "uid": "pod-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-dep-rs", "uid": "rs-1", "controller": true}],
                    "managedFields": [
                        {
                            "manager": "kube-controller-manager",
                            "fieldsV1": {
                                "f:spec": {
                                    "f:containers": {
                                        ".": {},
                                        "k:{\"name\":\"app\"}": {".": {}, "f:image": {}, "f:name": {}}
                                    }
                                }
                            }
                        },
                        {
                            "manager": "myapp-controller-manager",
                            "fieldsV1": {
                                "f:spec": {
                                    "f:containers": {
                                        ".": {},
                                        "k:{\"name\":\"sidecar\"}": {".": {}, "f:image": {}}
                                    }
                                }
                            }
                        }
                    ]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:v2", "args": ["--proxy"]}
                    ]
                }
            }),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "myapp-controller-manager".into(),
            namespace: "apps".into(),
            service_account: "myapp-controller-manager".into(),
            container_name: "manager".into(),
            rbac_rules: vec![
                crate::discovery::RbacRule {
                    api_groups: vec!["apps".into()],
                    resources: vec!["replicasets".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["pods".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "patch".into(),
                    ],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let mut spec = base_spec();
        let mut footprint = crate::discovery::discover_footprint(&target, &spec);
        footprint.add_confirmed_managers(["myapp-controller-manager"]);
        let seed = crate::sanitize::sanitize_snapshot(&prod, &footprint, &spec);
        assert!(seed.objects.contains_key(&pod_key));
        let seed_containers = seed.objects[&pod_key]
            .raw
            .pointer("/spec/containers")
            .and_then(serde_json::Value::as_array)
            .expect("containers");
        assert_eq!(seed_containers.len(), 2);
        assert_eq!(seed_containers[0]["image"], "app:v1");
        assert_eq!(seed_containers[1]["name"], "sidecar");
        assert_eq!(seed_containers[1]["args"], json!(["--proxy"]));
        assert!(seed_containers[1].get("image").is_none());

        // Missing or wrong sidecar image reports SpecMismatch.
        let shadow_missing = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        let divs = diff_observables(&prod, &shadow_missing, &seed, &footprint, &spec);
        assert_eq!(divs.len(), 1);
        assert_eq!(divs[0].kind, DivergenceKind::SpecMismatch);

        // ignorePaths covering `spec.containers.image` suppresses that mismatch cleanly.
        spec.diff.ignore_paths.push(IgnorePathRule {
            gvr: Some(GvrSelector::core("v1", "pods")),
            path: vec!["spec".into(), "containers".into(), "image".into()],
        });
        assert!(diff_observables(&prod, &shadow_missing, &seed, &footprint, &spec).is_empty());
        spec.diff.ignore_paths.clear();

        // When shadow re-injects sidecar.image = "sidecar:v2", diff converges cleanly.
        let mut shadow_matched = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        shadow_matched.insert(StoredObject::new(
            pod_key,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-dep-pod",
                    "namespace": "apps",
                    "uid": "pod-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-dep-rs", "uid": "rs-1", "controller": true}]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:v2", "args": ["--proxy"]}
                    ]
                }
            }),
        ));
        assert!(diff_observables(&prod, &shadow_matched, &seed, &footprint, &spec).is_empty());
    }

    #[test]
    fn shared_kubebuilder_manager_converges_when_foreign_and_root_paths_are_untouched() {
        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let cm_gvr = GvrSelector::core("v1", "configmaps");

        let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "platform-app");
        let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "platform-app-dep");
        let other_owner_key = ObjectKey::namespaced(
            GvrSelector::new("other.io", "v1", "otherapps"),
            "team-b",
            "other-app",
        );
        let foreign_cm_key = ObjectKey::namespaced(cm_gvr, "team-b", "other-cm");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            myapp_key,
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "platform-app",
                    "namespace": "apps",
                    "uid": "myapp-1",
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}}]
                },
                "spec": {"replicas": 2}
            }),
        ));
        prod.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "platform-app-dep",
                    "namespace": "apps",
                    "uid": "dep-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "platform-app", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"replicas": 2}
            }),
        ));
        prod.insert(StoredObject::new(
            other_owner_key,
            json!({
                "apiVersion": "other.io/v1",
                "kind": "OtherApp",
                "metadata": {"name": "other-app", "namespace": "team-b", "uid": "other-uid-1"}
            }),
        ));
        prod.insert(StoredObject::new(
            foreign_cm_key,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "other-cm",
                    "namespace": "team-b",
                    "uid": "cm-1",
                    "ownerReferences": [{"apiVersion": "other.io/v1", "kind": "OtherApp", "name": "other-app", "uid": "other-uid-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {"f:k": {}}}}]
                },
                "data": {"k": "v"}
            }),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "myapp-controller-manager".into(),
            namespace: "apps".into(),
            service_account: "myapp-controller-manager".into(),
            container_name: "manager".into(),
            served_versions: BTreeMap::from([(
                ("example.io".into(), "myapps".into()),
                "v1".into(),
            )]),
            rbac_rules: vec![
                crate::discovery::RbacRule {
                    api_groups: vec!["example.io".into()],
                    resources: vec!["myapps".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "update".into(),
                        "patch".into(),
                    ],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["apps".into()],
                    resources: vec!["deployments".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "delete".into(),
                    ],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["configmaps".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "patch".into(),
                        "delete".into(),
                    ],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let mut spec = base_spec();
        spec.status_strip.clear();
        let mut footprint = crate::discovery::discover_footprint(&target, &spec);
        footprint.add_confirmed_managers(["manager"]);
        let seed = crate::sanitize::sanitize_snapshot(&prod, &footprint, &spec);

        let mut shadow = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        shadow.insert(StoredObject::new(
            dep_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "platform-app-dep",
                    "namespace": "apps",
                    "uid": "shadow-dep-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "platform-app", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"replicas": 2}
            }),
        ));
        assert!(diff_observables(&prod, &shadow, &seed, &footprint, &spec).is_empty());
    }

    #[test]
    fn ignore_paths_applies_identically_to_child_and_comanaged_pod_lists() {
        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let pod_gvr = GvrSelector::core("v1", "pods");
        let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");

        let myapp_key = ObjectKey::namespaced(myapp_gvr.clone(), "apps", "web");
        let child_pod_key = ObjectKey::namespaced(pod_gvr.clone(), "apps", "child-pod");
        let rs_key = ObjectKey::namespaced(rs_gvr, "apps", "web-rs");
        let comanaged_pod_key = ObjectKey::namespaced(pod_gvr.clone(), "apps", "comanaged-pod");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            myapp_key.clone(),
            json!({"apiVersion": "example.io/v1", "kind": "MyApp", "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1"}}),
        ));
        prod.insert(StoredObject::new(
            child_pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "child-pod",
                    "namespace": "apps",
                    "uid": "cpod-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:prod"}
                    ]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            rs_key,
            json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {"name": "web-rs", "namespace": "apps", "uid": "rs-1"}}),
        ));
        prod.insert(StoredObject::new(
            comanaged_pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "comanaged-pod",
                    "namespace": "apps",
                    "uid": "mpod-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-rs", "uid": "rs-1", "controller": true}],
                    "managedFields": [{
                        "manager": "manager",
                        "fieldsV1": {
                            "f:spec": {
                                "f:containers": {
                                    ".": {},
                                    "k:{\"name\":\"app\"}": {".": {}, "f:image": {}},
                                    "k:{\"name\":\"sidecar\"}": {".": {}, "f:image": {}}
                                }
                            }
                        }
                    }]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:prod"}
                    ]
                }
            }),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "myapp-controller".into(),
            namespace: "apps".into(),
            service_account: "myapp-controller".into(),
            container_name: "manager".into(),
            rbac_rules: vec![
                crate::discovery::RbacRule {
                    api_groups: vec!["example.io".into()],
                    resources: vec!["myapps".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["apps".into()],
                    resources: vec!["replicasets".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["pods".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "patch".into(),
                    ],
                    ..Default::default()
                },
            ],
            served_versions: BTreeMap::from([(
                ("example.io".into(), "myapps".into()),
                "v1".into(),
            )]),
            ..Default::default()
        };

        let mut spec = base_spec();
        spec.status_strip.clear();
        let mut footprint = crate::discovery::discover_footprint(&target, &spec);
        footprint.add_confirmed_managers(["manager"]);
        let seed = crate::sanitize::sanitize_snapshot(&prod, &footprint, &spec);
        assert!(seed.stripped_children.contains(&child_pod_key));
        assert!(!seed.stripped_children.contains(&comanaged_pod_key));

        // Build shadow differing only on `sidecar.image` on both child Pod and co-managed Pod.
        let mut shadow_sidecar_only = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        shadow_sidecar_only.insert(StoredObject::new(
            child_pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "child-pod",
                    "namespace": "apps",
                    "uid": "shadow-cpod-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:shadow"}
                    ]
                }
            }),
        ));
        shadow_sidecar_only.insert(StoredObject::new(
            comanaged_pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "comanaged-pod",
                    "namespace": "apps",
                    "uid": "mpod-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-rs", "uid": "rs-1", "controller": true}]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:shadow"}
                    ]
                }
            }),
        ));

        // 1. All-container rule `spec.containers.image` ignores both child and co-managed Pods.
        spec.diff.ignore_paths = vec![IgnorePathRule {
            gvr: Some(pod_gvr.clone()),
            path: vec!["spec".into(), "containers".into(), "image".into()],
        }];
        assert!(diff_observables(&prod, &shadow_sidecar_only, &seed, &footprint, &spec).is_empty());

        // 2. Explicit `k:{"name":"sidecar"}` ignores sidecar image drift on both Pods...
        spec.diff.ignore_paths = vec![IgnorePathRule {
            gvr: Some(pod_gvr),
            path: vec![
                "spec".into(),
                "containers".into(),
                "k:{\"name\":\"sidecar\"}".into(),
                "image".into(),
            ],
        }];
        assert!(diff_observables(&prod, &shadow_sidecar_only, &seed, &footprint, &spec).is_empty());

        // ...while keeping `app.image` drift visible on BOTH child and co-managed Pods.
        let mut shadow_app_diff = shadow_sidecar_only.clone();
        shadow_app_diff.insert(StoredObject::new(
            child_pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "child-pod",
                    "namespace": "apps",
                    "uid": "shadow-cpod-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v2"},
                        {"name": "sidecar", "image": "sidecar:shadow"}
                    ]
                }
            }),
        ));
        shadow_app_diff.insert(StoredObject::new(
            comanaged_pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "comanaged-pod",
                    "namespace": "apps",
                    "uid": "mpod-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-rs", "uid": "rs-1", "controller": true}]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v2"},
                        {"name": "sidecar", "image": "sidecar:shadow"}
                    ]
                }
            }),
        ));
        let divs = diff_observables(&prod, &shadow_app_diff, &seed, &footprint, &spec);
        let div_keys: BTreeSet<ObjectKey> = divs.iter().map(|d| d.key.clone()).collect();
        assert_eq!(div_keys, BTreeSet::from([child_pod_key, comanaged_pod_key]));
        assert!(divs.iter().all(|d| d.kind == DivergenceKind::SpecMismatch));
    }

    #[test]
    fn partial_multi_key_service_port_selector_matches_child_and_comanaged_ports_identically() {
        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let svc_gvr = GvrSelector::core("v1", "services");

        let myapp_key = ObjectKey::namespaced(myapp_gvr.clone(), "apps", "web");
        let child_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "child-svc");
        let comanaged_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "comanaged-svc");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            myapp_key,
            json!({"apiVersion": "example.io/v1", "kind": "MyApp", "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1"}}),
        ));
        prod.insert(StoredObject::new(
            child_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "child-svc",
                    "namespace": "apps",
                    "uid": "csvc-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}]
                },
                "spec": {
                    "ports": [
                        {"port": 80, "protocol": "TCP", "targetPort": 8080},
                        {"port": 81, "protocol": "TCP", "targetPort": 8081}
                    ]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            comanaged_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "comanaged-svc",
                    "namespace": "apps",
                    "uid": "msvc-1",
                    "managedFields": [{
                        "manager": "manager",
                        "fieldsV1": {
                            "f:spec": {
                                "f:ports": {
                                    ".": {},
                                    "k:{\"port\":80,\"protocol\":\"TCP\"}": {".": {}, "f:targetPort": {}},
                                    "k:{\"port\":81,\"protocol\":\"TCP\"}": {".": {}, "f:targetPort": {}}
                                }
                            }
                        }
                    }]
                },
                "spec": {
                    "ports": [
                        {"port": 80, "protocol": "TCP", "targetPort": 8080},
                        {"port": 81, "protocol": "TCP", "targetPort": 8081}
                    ]
                }
            }),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "myapp-controller".into(),
            namespace: "apps".into(),
            service_account: "myapp-controller".into(),
            container_name: "manager".into(),
            rbac_rules: vec![
                crate::discovery::RbacRule {
                    api_groups: vec!["example.io".into()],
                    resources: vec!["myapps".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["services".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "patch".into(),
                    ],
                    ..Default::default()
                },
            ],
            served_versions: BTreeMap::from([(
                ("example.io".into(), "myapps".into()),
                "v1".into(),
            )]),
            ..Default::default()
        };

        let mut spec = base_spec();
        spec.status_strip.clear();
        spec.diff.ignore_paths = vec![IgnorePathRule {
            gvr: Some(svc_gvr),
            path: vec![
                "spec".into(),
                "ports".into(),
                "k:{\"port\":80}".into(),
                "targetPort".into(),
            ],
        }];
        let mut footprint = crate::discovery::discover_footprint(&target, &spec);
        footprint.add_confirmed_managers(["manager"]);
        let seed = crate::sanitize::sanitize_snapshot(&prod, &footprint, &spec);
        assert!(seed.stripped_children.contains(&child_svc_key));
        assert!(!seed.stripped_children.contains(&comanaged_svc_key));

        // Differing only port 80 targetPort converges on BOTH child and co-managed Services.
        let mut shadow_port80_diff = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        shadow_port80_diff.insert(StoredObject::new(
            child_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "child-svc",
                    "namespace": "apps",
                    "uid": "shadow-csvc-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}]
                },
                "spec": {
                    "ports": [
                        {"port": 80, "protocol": "TCP", "targetPort": 9090},
                        {"port": 81, "protocol": "TCP", "targetPort": 8081}
                    ]
                }
            }),
        ));
        shadow_port80_diff.insert(StoredObject::new(
            comanaged_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "comanaged-svc",
                    "namespace": "apps",
                    "uid": "msvc-1"
                },
                "spec": {
                    "ports": [
                        {"port": 80, "protocol": "TCP", "targetPort": 9090},
                        {"port": 81, "protocol": "TCP", "targetPort": 8081}
                    ]
                }
            }),
        ));
        assert!(diff_observables(&prod, &shadow_port80_diff, &seed, &footprint, &spec).is_empty());

        // Port 81 control drift remains visible on BOTH Services.
        let mut shadow_port81_diff = shadow_port80_diff;
        shadow_port81_diff.insert(StoredObject::new(
            child_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "child-svc",
                    "namespace": "apps",
                    "uid": "shadow-csvc-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}]
                },
                "spec": {
                    "ports": [
                        {"port": 80, "protocol": "TCP", "targetPort": 9090},
                        {"port": 81, "protocol": "TCP", "targetPort": 9091}
                    ]
                }
            }),
        ));
        shadow_port81_diff.insert(StoredObject::new(
            comanaged_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "comanaged-svc",
                    "namespace": "apps",
                    "uid": "msvc-1"
                },
                "spec": {
                    "ports": [
                        {"port": 80, "protocol": "TCP", "targetPort": 9090},
                        {"port": 81, "protocol": "TCP", "targetPort": 9091}
                    ]
                }
            }),
        ));
        let divs = diff_observables(&prod, &shadow_port81_diff, &seed, &footprint, &spec);
        let div_keys: BTreeSet<ObjectKey> = divs.iter().map(|d| d.key.clone()).collect();
        assert_eq!(div_keys, BTreeSet::from([child_svc_key, comanaged_svc_key]));
        assert!(divs.iter().all(|d| d.kind == DivergenceKind::SpecMismatch));
    }

    #[test]
    fn separate_patch_manager_comanaged_write_reports_spec_mismatch_locally() {
        let svc_gvr = GvrSelector::core("v1", "services");
        let child_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "child-svc");
        let shared_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "shared-svc");
        let foreign_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "foreign-svc");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            child_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "child-svc",
                    "namespace": "apps",
                    "uid": "child-1",
                    "labels": {"managed-by": "demo-op"},
                    "managedFields": [{"manager": "svc-creator", "operation": "Apply", "apiVersion": "v1", "fieldsV1": {"f:spec": {"f:type": {}}}}]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        prod.insert(StoredObject::new(
            shared_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "shared-svc",
                    "namespace": "apps",
                    "uid": "shared-1",
                    "labels": {"app": "shared"}
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        // Unrelated Service whose label is owned by `"label-patcher"` in prod, untouched by shadow.
        prod.insert(StoredObject::new(
            foreign_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "foreign-svc",
                    "namespace": "apps",
                    "uid": "foreign-1",
                    "labels": {"other": "keep"},
                    "managedFields": [{"manager": "label-patcher", "operation": "Apply", "apiVersion": "v1", "fieldsV1": {"f:metadata": {"f:labels": {"f:other": {}}}}}]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "demo-op".into(),
            namespace: "apps".into(),
            service_account: "demo-op".into(),
            container_name: "manager".into(),
            rbac_rules: vec![crate::discovery::RbacRule {
                api_groups: vec!["".into()],
                resources: vec!["services".into()],
                verbs: vec![
                    "get".into(),
                    "list".into(),
                    "watch".into(),
                    "create".into(),
                    "patch".into(),
                    "delete".into(),
                ],
                ..Default::default()
            }],
            ..Default::default()
        };

        let mut spec = base_spec();
        spec.status_strip.clear();
        spec.discovery.extra_child_selectors = vec![cupeler_types::ChildSelector {
            gvr: svc_gvr,
            namespace: Some("apps".into()),
            match_labels: BTreeMap::from([("managed-by".into(), "demo-op".into())]),
        }];
        let mut footprint = crate::discovery::discover_footprint(&target, &spec);
        footprint.add_confirmed_managers(["svc-creator"]);
        let seed = crate::sanitize::sanitize_snapshot(&prod, &footprint, &spec);
        assert!(seed.stripped_children.contains(&child_svc_key));
        assert_eq!(seed.objects[&foreign_svc_key].label("other"), Some("keep"));

        // Shadow recreates `child-svc` identically as `svc-creator` and adds `synced: "true"`
        // onto `shared-svc` via SSA as `label-patcher`.
        let mut shadow = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        shadow.insert(StoredObject::new(
            child_svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "child-svc",
                    "namespace": "apps",
                    "uid": "shadow-child-1",
                    "labels": {"managed-by": "demo-op"},
                    "managedFields": [{"manager": "svc-creator", "operation": "Apply", "apiVersion": "v1", "fieldsV1": {"f:spec": {"f:type": {}}}}]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        shadow.insert(StoredObject::new(
            shared_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "shared-svc",
                    "namespace": "apps",
                    "uid": "shared-1",
                    "labels": {"app": "shared", "synced": "true"},
                    "managedFields": [{"manager": "label-patcher", "operation": "Apply", "apiVersion": "v1", "fieldsV1": {"f:metadata": {"f:labels": {"f:synced": {}}}}}]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let divs = diff_observables(&prod, &shadow, &seed, &footprint, &spec);
        assert_eq!(divs.len(), 1);
        assert_eq!(divs[0].key, shared_svc_key);
        assert_eq!(divs[0].kind, DivergenceKind::SpecMismatch);
    }

    #[test]
    fn detects_split_finalizer_delete_untouched_recovery_shell_and_shared_conditions_slice() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let term_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "stuck-terminating");
        let cond_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "shared-cond");
        let rec_key = ObjectKey::namespaced(dep_gvr.clone(), "apps", "orphaned-rec");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            term_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {
                    "name": "stuck-terminating",
                    "namespace": "apps",
                    "uid": "t-1",
                    "deletionTimestamp": "2026-01-01T00:00:00Z",
                    "finalizers": ["op.io/fin"]
                },
                "status": {"accepted": true}
            }),
        ));
        prod.insert(StoredObject::new(
            cond_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "shared-cond", "namespace": "apps", "uid": "c-1"},
                "status": {
                    "conditions": [
                        {"type": "OpReady", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"}
                    ]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            rec_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "orphaned-rec", "namespace": "apps", "uid": "rec-1", "labels": {"recovery": "true"}},
                "spec": {"replicas": 1}
            }),
        ));

        let mut spec = base_spec();
        spec.status_strip = vec![StatusStripRule::shared_slice_by_field(
            route_gvr.clone(),
            vec!["status".into(), "conditions".into()],
            "type",
            "OpReady",
        )];
        spec.discovery.recovery_evidence = vec![cupeler_types::ChildSelector {
            gvr: dep_gvr.clone(),
            match_labels: BTreeMap::from([("recovery".into(), "true".into())]),
            namespace: None,
        }];
        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([route_gvr.clone(), dep_gvr.clone()]),
            output_gvrs: BTreeSet::from([dep_gvr]),
            status_output_gvrs: BTreeSet::from([route_gvr]),
            ..DiscoveredFootprint::default()
        };

        let seed = crate::sanitize::sanitize_snapshot(&prod, &footprint, &spec);

        // Shadow finalized & deleted `term_key`, converged `cond_key` with a newer
        // `lastTransitionTime`, and NEVER touched the `rec_key` shell.
        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
            cond_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "shared-cond", "namespace": "apps", "uid": "c-1"},
                "status": {
                    "conditions": [
                        {"type": "OpReady", "status": "True", "lastTransitionTime": "2026-12-18T12:00:00Z"}
                    ]
                }
            }),
        ));
        shadow.insert(seed.objects[&rec_key].clone());

        let divs = diff_observables(&prod, &shadow, &seed, &footprint, &spec);
        assert!(
            divs.iter()
                .any(|d| d.key == term_key && d.kind == DivergenceKind::UnexpectedInShadow),
            "shadow finalizing a stuck prod input must report UnexpectedInShadow, got {divs:?}"
        );
        assert!(
            !divs.iter().any(|d| d.key == cond_key),
            "shared status.conditions slice with only lastTransitionTime diff must converge, got {divs:?}"
        );
        assert!(
            divs.iter()
                .any(|d| d.key == rec_key && d.kind == DivergenceKind::MissingInShadow),
            "untouched recoveryEvidence shell must report MissingInShadow, got {divs:?}"
        );
    }

    #[test]
    fn recovery_evidence_metadata_only_marker_converges_and_untouched_payload_shell_stays_report_only()
     {
        use crate::remediate::plan_divergence_remediation;

        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let marker_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "migration-marker");
        let payload_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "ca-recovery");

        let mut spec = base_spec();
        spec.mode = cupeler_types::AssayMode::Remediate;
        spec.discovery.recovery_evidence = vec![cupeler_types::ChildSelector {
            gvr: cm_gvr.clone(),
            match_labels: BTreeMap::from([("cupeler.org/recovery".into(), "true".into())]),
            namespace: None,
        }];
        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([cm_gvr.clone()]),
            output_gvrs: BTreeSet::from([cm_gvr]),
            ..DiscoveredFootprint::default()
        };

        // Case A: Label-selected, metadata-only ConfigMap used as existence marker.
        // Cold start reads it and leaves it untouched (zero managedFields writes).
        let mut prod_marker = ClusterSnapshot::default();
        prod_marker.insert(StoredObject::new(
            marker_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "migration-marker",
                    "namespace": "apps",
                    "uid": "cm-marker-1",
                    "resourceVersion": "42",
                    "labels": {"cupeler.org/recovery": "true"}
                }
            }),
        ));
        let seed_marker = crate::sanitize::sanitize_snapshot(&prod_marker, &footprint, &spec);
        let mut shadow_marker = ClusterSnapshot::default();
        shadow_marker.insert(seed_marker.objects[&marker_key].clone());

        let marker_divs = diff_observables(
            &prod_marker,
            &shadow_marker,
            &seed_marker,
            &footprint,
            &spec,
        );
        assert!(
            marker_divs.is_empty(),
            "unchanged metadata-only recovery marker must converge without divergence, got {marker_divs:?}"
        );
        let marker_plan = plan_divergence_remediation(
            &marker_divs,
            &seed_marker,
            &prod_marker,
            &footprint,
            &spec,
        );
        assert_eq!(
            marker_plan.recommended_action,
            cupeler_types::RemediationActionKind::None
        );
        assert!(marker_plan.executable_steps.is_empty());

        // Case B: Payload-bearing recoveryEvidence object untouched by shadow still reports
        // MissingInShadow in Audit/diff, but Remediate keeps it report-only (never deletes).
        let mut prod_payload = ClusterSnapshot::default();
        prod_payload.insert(StoredObject::new(
            payload_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "ca-recovery",
                    "namespace": "apps",
                    "uid": "cm-payload-1",
                    "labels": {"cupeler.org/recovery": "true"}
                },
                "data": {"cert": "pem-data"}
            }),
        ));
        let seed_payload = crate::sanitize::sanitize_snapshot(&prod_payload, &footprint, &spec);
        let mut shadow_payload = ClusterSnapshot::default();
        shadow_payload.insert(seed_payload.objects[&payload_key].clone());

        let payload_divs = diff_observables(
            &prod_payload,
            &shadow_payload,
            &seed_payload,
            &footprint,
            &spec,
        );
        assert_eq!(payload_divs.len(), 1);
        assert_eq!(payload_divs[0].key, payload_key);
        assert_eq!(payload_divs[0].kind, DivergenceKind::MissingInShadow);
        let payload_plan = plan_divergence_remediation(
            &payload_divs,
            &seed_payload,
            &prod_payload,
            &footprint,
            &spec,
        );
        assert_eq!(
            payload_plan.recommended_action,
            cupeler_types::RemediationActionKind::None
        );
        assert!(payload_plan.executable_steps.is_empty());
    }

    #[test]
    fn untouched_scratch_synthesized_default_sa_does_not_cause_unexpected_in_shadow() {
        let sa_gvr = GvrSelector::core("v1", "serviceaccounts");
        let sa_key = ObjectKey::namespaced(sa_gvr.clone(), "apps", "default");
        let prod = ClusterSnapshot::default();
        let seed = SanitizedSeed::default();

        let mut footprint = DiscoveredFootprint::default();
        footprint.output_gvrs.insert(sa_gvr.clone());
        footprint
            .output_scopes
            .insert(sa_gvr.clone(), crate::discovery::ResourceScope::Cluster);
        footprint
            .creatable_output_scopes
            .insert(sa_gvr, crate::discovery::ResourceScope::Cluster);

        let mut shadow_untouched = ClusterSnapshot::default();
        shadow_untouched.insert(StoredObject::new(
            sa_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {
                    "name": "default",
                    "namespace": "apps",
                    "annotations": {
                        cupeler_types::SCRATCH_SYNTHESIZED_ANNOTATION: "true"
                    },
                    "managedFields": [
                        {"manager": "kube-apiserver", "operation": "Update"}
                    ]
                },
                "automountServiceAccountToken": false
            }),
        ));

        let spec = base_spec();
        assert!(
            diff_observables(&prod, &shadow_untouched, &seed, &footprint, &spec).is_empty(),
            "untouched scratch-synthesized default SA must not report UnexpectedInShadow"
        );

        // If a non-reserved operator manager mutates/recreates that SA in shadow, report it.
        let mut shadow_mutated = ClusterSnapshot::default();
        shadow_mutated.insert(StoredObject::new(
            sa_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {
                    "name": "default",
                    "namespace": "apps",
                    "annotations": {
                        cupeler_types::SCRATCH_SYNTHESIZED_ANNOTATION: "true"
                    },
                    "managedFields": [
                        {"manager": "tenant-op", "operation": "Apply"}
                    ]
                }
            }),
        ));
        let divs = diff_observables(&prod, &shadow_mutated, &seed, &footprint, &spec);
        assert_eq!(divs.len(), 1);
        assert_eq!(divs[0].key, sa_key);
        assert_eq!(divs[0].kind, DivergenceKind::UnexpectedInShadow);
    }
}
