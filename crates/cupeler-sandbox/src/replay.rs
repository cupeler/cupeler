//! Environment-owned `.status` replay stub.
//!
//! A scratch sandbox contains no `kubelet` or cloud LB controller. When the
//! shadow operator creates a child resource (e.g., `Service`), this stub replays
//! the matching environment-owned `.status` fragment captured from prod so
//! status-dependent reconcilers can finish converging.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_core::canonical::{canonicalize_status, canonicalize_status_in_conditions};
use cupeler_core::snapshot::ClusterSnapshot;
use cupeler_types::ObjectKey;
use serde_json::{Map, Value};

/// Status patch to apply to a scratch cluster object's `/status` subresource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusReplayPatch {
    /// Target object in the scratch `kube-apiserver`.
    pub key: ObjectKey,
    /// Fragment to deep-merge into `.status`.
    pub status_fragment: Value,
}

fn lookup_configured_slice_keys<'a>(
    slice_keys: &'a BTreeMap<Vec<String>, BTreeSet<String>>,
    path: &[&str],
) -> Option<&'a BTreeSet<String>> {
    slice_keys
        .iter()
        .find(|(k, fields)| {
            !fields.is_empty()
                && k.len() == path.len()
                && k.iter().zip(path.iter()).all(|(a, b)| a.as_str() == *b)
        })
        .map(|(_, fields)| fields)
}

fn configured_slice_key_match(
    configured_keys: &BTreeSet<String>,
    eo: &Map<String, Value>,
    io: &Map<String, Value>,
) -> bool {
    // Support multiple SharedSliceByField rules on the same slice with distinct
    // discriminator fields (OR semantics): require at least one configured key
    // present and equal on both items, and never disagree on any configured key
    // present on either item.
    let has_shared_key = configured_keys
        .iter()
        .any(|k| eo.get(k).is_some_and(|v| !v.is_null()) && eo.get(k) == io.get(k));
    if !has_shared_key {
        return false;
    }
    if configured_keys
        .iter()
        .any(|k| (eo.contains_key(k) || io.contains_key(k)) && eo.get(k) != io.get(k))
    {
        return false;
    }
    // Preserve distinct sub-entries under the same owner (for example multiple
    // parentRefs or multiple check/condition types per controllerName).
    for secondary in ["parentRef", "type", "name"] {
        if configured_keys.contains(secondary) {
            continue;
        }
        if (eo.contains_key(secondary) || io.contains_key(secondary))
            && eo.get(secondary) != io.get(secondary)
        {
            return false;
        }
    }
    true
}

fn well_known_list_map_key_match(field: Option<&str>, existing: &Value, item: &Value) -> bool {
    let (Some(eo), Some(io)) = (existing.as_object(), item.as_object()) else {
        return false;
    };
    match field {
        Some("conditions") => {
            if (eo.contains_key("controllerName") || io.contains_key("controllerName"))
                && eo.get("controllerName") != io.get("controllerName")
            {
                return false;
            }
            eo.get("type").is_some_and(|v| !v.is_null()) && eo.get("type") == io.get("type")
        }
        Some("parents") => {
            eo.get("controllerName").is_some_and(|v| !v.is_null())
                && eo.get("controllerName") == io.get("controllerName")
                && eo.get("parentRef") == io.get("parentRef")
        }
        Some("addresses") => {
            let Some(et) = eo.get("type").filter(|v| !v.is_null()) else {
                return false;
            };
            let Some(it) = io.get("type").filter(|v| !v.is_null()) else {
                return false;
            };
            if et != it {
                return false;
            }
            if let (Some(ev), Some(iv)) = (
                eo.get("value").filter(|v| !v.is_null()),
                io.get("value").filter(|v| !v.is_null()),
            ) {
                return ev == iv;
            }
            if let (Some(ea), Some(ia)) = (
                eo.get("address").filter(|v| !v.is_null()),
                io.get("address").filter(|v| !v.is_null()),
            ) {
                return ea == ia;
            }
            false
        }
        Some("ingress") => {
            if eo.contains_key("ip") || io.contains_key("ip") {
                return eo.get("ip").is_some_and(|v| !v.is_null()) && eo.get("ip") == io.get("ip");
            }
            if eo.contains_key("hostname") || io.contains_key("hostname") {
                return eo.get("hostname").is_some_and(|v| !v.is_null())
                    && eo.get("hostname") == io.get("hostname");
            }
            false
        }
        Some(
            "listeners"
            | "containerStatuses"
            | "initContainerStatuses"
            | "ephemeralContainerStatuses",
        ) => eo.get("name").is_some_and(|v| !v.is_null()) && eo.get("name") == io.get("name"),
        // Unknown/custom list without configured slice identity: avoid overwriting
        // entries on a guessed key so separate owners' entries are never clobbered.
        _ => false,
    }
}

fn contains_fragment_canon(existing: &Value, fragment: &Value) -> bool {
    match (existing, fragment) {
        (Value::Object(e), Value::Object(f)) => f
            .iter()
            .all(|(k, v)| e.get(k).is_some_and(|ev| contains_fragment_canon(ev, v))),
        (Value::Array(e), Value::Array(f)) => f
            .iter()
            .all(|fi| e.iter().any(|ei| contains_fragment_canon(ei, fi))),
        (a, b) => a == b,
    }
}

fn contains_fragment(existing: &Value, fragment: &Value) -> bool {
    let e_canon = canonicalize_status(existing, &[]);
    let f_canon = canonicalize_status(fragment, &[]);
    contains_fragment_canon(&e_canon, &f_canon)
}

fn contains_fragment_in_field(existing: &Value, fragment: &Value, field: Option<&str>) -> bool {
    let in_conditions = field == Some("conditions");
    let e_canon = canonicalize_status_in_conditions(existing, in_conditions, &[]);
    let f_canon = canonicalize_status_in_conditions(fragment, in_conditions, &[]);
    contains_fragment_canon(&e_canon, &f_canon)
}

fn deep_merge_field<'a>(
    dst: &mut Value,
    src: &'a Value,
    path: &mut Vec<&'a str>,
    slice_keys: &BTreeMap<Vec<String>, BTreeSet<String>>,
) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                path.push(k.as_str());
                deep_merge_field(
                    d.entry(k.clone()).or_insert(Value::Null),
                    v,
                    path,
                    slice_keys,
                );
                path.pop();
            }
        }
        (Value::Array(d), Value::Array(s)) => {
            let field = path.last().copied();
            let configured = lookup_configured_slice_keys(slice_keys, path);
            for item in s {
                let matched_idx = if let Some(keys) = configured {
                    item.as_object().and_then(|io| {
                        // Only perform 1-to-1 in-place upsert for this item when its
                        // configured identity matches uniquely in BOTH `s` and `d`.
                        let src_matches = s
                            .iter()
                            .filter(|other| {
                                other
                                    .as_object()
                                    .is_some_and(|oo| configured_slice_key_match(keys, io, oo))
                            })
                            .count();
                        if src_matches != 1 {
                            return None;
                        }
                        let mut dst_match = None;
                        for (idx, ex) in d.iter().enumerate() {
                            if ex
                                .as_object()
                                .is_some_and(|eo| configured_slice_key_match(keys, eo, io))
                            {
                                if dst_match.is_some() {
                                    return None;
                                }
                                dst_match = Some(idx);
                            }
                        }
                        dst_match
                    })
                } else {
                    d.iter()
                        .position(|ex| well_known_list_map_key_match(field, ex, item))
                };
                if let Some(idx) = matched_idx {
                    deep_merge_field(&mut d[idx], item, path, slice_keys);
                } else if !d
                    .iter()
                    .any(|existing| contains_fragment_in_field(existing, item, field))
                {
                    d.push(item.clone());
                }
            }
        }
        (d, s) => *d = s.clone(),
    }
}

/// Deep-merges `fragment` into `target["status"]`, using `slice_keys` (configured
/// `SharedSliceByField` identity fields keyed by status-relative slice path) to
/// match shared-slice entries without overwriting separate owners.
pub fn apply_status_replay_with_slice_keys(
    target: &mut Value,
    fragment: &Value,
    slice_keys: &BTreeMap<Vec<String>, BTreeSet<String>>,
) {
    let Some(obj) = target.as_object_mut() else {
        return;
    };
    let status = obj
        .entry("status".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let mut path = Vec::new();
    deep_merge_field(status, fragment, &mut path, slice_keys);
}

/// Deep-merges `fragment` into `target["status"]`.
pub fn apply_status_replay(target: &mut Value, fragment: &Value) {
    let empty = BTreeMap::new();
    apply_status_replay_with_slice_keys(target, fragment, &empty);
}

/// Computes `/status` replay patches for scratch objects whose saved
/// environment-owned `.status` has not yet been applied.
#[must_use]
pub fn compute_status_replays(
    scratch_current: &ClusterSnapshot,
    replay_map: &BTreeMap<ObjectKey, Value>,
) -> Vec<StatusReplayPatch> {
    let mut patches = Vec::new();
    for (key, fragment) in replay_map {
        let Some(obj) = scratch_current.get(key) else {
            continue;
        };
        let already_present = obj
            .raw
            .get("status")
            .is_some_and(|s| contains_fragment(s, fragment));
        if !already_present {
            patches.push(StatusReplayPatch {
                key: key.clone(),
                status_fragment: fragment.clone(),
            });
        }
    }
    patches
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_core::snapshot::StoredObject;
    use cupeler_types::GvrSelector;
    use serde_json::json;

    #[test]
    fn replays_missing_load_balancer_status_idempotently() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
        let replay_map = BTreeMap::from([(
            svc_key.clone(),
            json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}}),
        )]);

        let mut scratch = ClusterSnapshot::default();
        scratch.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "gw-svc", "namespace": "infra"},
                "spec": {"type": "LoadBalancer"}
            }),
        ));

        let patches = compute_status_replays(&scratch, &replay_map);
        assert_eq!(patches.len(), 1);

        let mut obj = scratch.get(&svc_key).expect("svc").clone();
        apply_status_replay(&mut obj.raw, &patches[0].status_fragment);
        scratch.insert(obj);

        assert!(compute_status_replays(&scratch, &replay_map).is_empty());
    }

    #[test]
    fn replays_shared_slice_external_entries_without_overwriting_target_entries() {
        let route_key = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
            "apps",
            "r1",
        );
        let replay_map = BTreeMap::from([(
            route_key.clone(),
            json!({"parents": [{"controllerName": "other.io/gw", "accepted": true}]}),
        )]);
        let mut scratch = ClusterSnapshot::default();
        scratch.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r1", "namespace": "apps"},
                "status": {
                    "parents": [{"controllerName": "minkgw.io/gw", "accepted": true}]
                }
            }),
        ));

        let patches = compute_status_replays(&scratch, &replay_map);
        assert_eq!(patches.len(), 1);
        let mut obj = scratch.get(&route_key).expect("route").clone();
        apply_status_replay(&mut obj.raw, &patches[0].status_fragment);
        scratch.insert(obj);

        let parents = scratch.get(&route_key).expect("route").raw["status"]["parents"]
            .as_array()
            .expect("parents array");
        assert_eq!(parents.len(), 2);
        assert!(
            parents
                .iter()
                .any(|p| p["controllerName"] == "minkgw.io/gw")
        );
        assert!(parents.iter().any(|p| p["controllerName"] == "other.io/gw"));
        assert!(compute_status_replays(&scratch, &replay_map).is_empty());
    }

    #[test]
    fn upserts_conditions_without_duplicating_keys_and_ignores_volatile_timestamps() {
        let dep_key =
            ObjectKey::namespaced(GvrSelector::new("apps", "v1", "deployments"), "apps", "web");
        let replay_map = BTreeMap::from([(
            dep_key.clone(),
            json!({
                "conditions": [{
                    "type": "Available",
                    "status": "True",
                    "reason": "MinimumReplicasAvailable",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }],
                "addresses": [
                    {"type": "IPAddress", "value": "10.0.0.1"},
                    {"type": "IPAddress", "value": "10.0.0.2"}
                ]
            }),
        )]);

        // Scratch already has Available=False with a newer timestamp and one IPAddress.
        let mut scratch = ClusterSnapshot::default();
        scratch.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web", "namespace": "apps"},
                "status": {
                    "conditions": [{
                        "type": "Available",
                        "status": "False",
                        "reason": "MinimumReplicasUnavailable",
                        "lastTransitionTime": "2026-01-02T00:00:00Z"
                    }],
                    "addresses": [
                        {"type": "IPAddress", "value": "10.0.0.1"}
                    ]
                }
            }),
        ));

        let patches = compute_status_replays(&scratch, &replay_map);
        assert_eq!(patches.len(), 1);
        let mut obj = scratch.get(&dep_key).expect("dep").clone();
        apply_status_replay(&mut obj.raw, &patches[0].status_fragment);

        // Must upsert the single Available condition (no duplicate type="Available")
        // while keeping both distinct IPAddress values!
        let conditions = obj.raw["status"]["conditions"]
            .as_array()
            .expect("conditions");
        assert_eq!(conditions.len(), 1);
        assert_eq!(conditions[0]["type"], "Available");
        assert_eq!(conditions[0]["status"], "True");
        let addresses = obj.raw["status"]["addresses"]
            .as_array()
            .expect("addresses");
        assert_eq!(addresses.len(), 2);

        // Simulate scratch updating only lastTransitionTime on the condition: must remain quiescent!
        obj.raw["status"]["conditions"][0]["lastTransitionTime"] = json!("2026-05-05T12:34:56Z");
        scratch.insert(obj);
        assert!(
            compute_status_replays(&scratch, &replay_map).is_empty(),
            "condition timestamp drift must not trigger repeated status replay patches"
        );
    }

    #[test]
    fn custom_shared_status_slice_preserves_separate_owners_and_converges_without_second_patch() {
        let cr_key = ObjectKey::namespaced(
            GvrSelector::new("example.io", "v1", "widgets"),
            "apps",
            "w1",
        );
        let replay_map = BTreeMap::from([(
            cr_key.clone(),
            json!({
                "checks": [
                    {"controllerName": "b", "type": "Ready", "status": "True"},
                    {"controllerName": "c", "type": "Ready", "status": "True"}
                ]
            }),
        )]);

        // Case 1: Standalone apply_status_replay (no configured slice identity) must NOT
        // treat custom `status.checks` as a type-only conditions list and clobber a/b.
        let mut scratch = ClusterSnapshot::default();
        scratch.insert(StoredObject::new(
            cr_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps"},
                "status": {
                    "checks": [{"controllerName": "a", "type": "Ready", "status": "True"}]
                }
            }),
        ));
        let patches = compute_status_replays(&scratch, &replay_map);
        assert_eq!(patches.len(), 1);
        let mut obj = scratch.get(&cr_key).expect("cr").clone();
        apply_status_replay(&mut obj.raw, &patches[0].status_fragment);
        scratch.insert(obj);

        let checks = scratch.get(&cr_key).expect("cr").raw["status"]["checks"]
            .as_array()
            .expect("checks");
        let owners: BTreeSet<&str> = checks
            .iter()
            .filter_map(|e| e.get("controllerName").and_then(Value::as_str))
            .collect();
        assert_eq!(owners, BTreeSet::from(["a", "b", "c"]));
        assert_eq!(checks.len(), 3);
        assert!(
            compute_status_replays(&scratch, &replay_map).is_empty(),
            "all replayed owners must survive so no second patch is emitted"
        );

        // Case 2: Configured SharedSliceByField identity key upserts matching owner `b`
        // in place (False -> True) while retaining `a` and `c` and emitting no second patch.
        let slice_keys = BTreeMap::from([(
            vec!["checks".to_string()],
            BTreeSet::from(["controllerName".to_string()]),
        )]);
        let mut configured_scratch = ClusterSnapshot::default();
        configured_scratch.insert(StoredObject::new(
            cr_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps"},
                "status": {
                    "checks": [
                        {"controllerName": "a", "type": "Ready", "status": "True"},
                        {"controllerName": "b", "type": "Ready", "status": "False"}
                    ]
                }
            }),
        ));
        let patches = compute_status_replays(&configured_scratch, &replay_map);
        assert_eq!(patches.len(), 1);
        let mut obj = configured_scratch.get(&cr_key).expect("cr").clone();
        apply_status_replay_with_slice_keys(&mut obj.raw, &patches[0].status_fragment, &slice_keys);
        configured_scratch.insert(obj);

        let checks = configured_scratch.get(&cr_key).expect("cr").raw["status"]["checks"]
            .as_array()
            .expect("checks");
        assert_eq!(checks.len(), 3);
        let b_entry = checks
            .iter()
            .find(|e| e["controllerName"] == "b")
            .expect("b entry");
        assert_eq!(b_entry["status"], "True");
        assert!(compute_status_replays(&configured_scratch, &replay_map).is_empty());

        // Case 3: One-to-many items sharing the same owner key without secondary type/name
        // must not overwrite each other when replayed together.
        let multi_map = BTreeMap::from([(
            cr_key.clone(),
            json!({
                "checks": [
                    {"controllerName": "b", "probe": "dns", "ok": true},
                    {"controllerName": "b", "probe": "tls", "ok": true}
                ]
            }),
        )]);
        let mut multi_scratch = ClusterSnapshot::default();
        multi_scratch.insert(StoredObject::new(
            cr_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps"},
                "status": {
                    "checks": [{"controllerName": "a", "probe": "dns", "ok": true}]
                }
            }),
        ));
        let patches = compute_status_replays(&multi_scratch, &multi_map);
        assert_eq!(patches.len(), 1);
        let mut obj = multi_scratch.get(&cr_key).expect("cr").clone();
        apply_status_replay_with_slice_keys(&mut obj.raw, &patches[0].status_fragment, &slice_keys);
        multi_scratch.insert(obj);
        let checks = multi_scratch.get(&cr_key).expect("cr").raw["status"]["checks"]
            .as_array()
            .expect("checks");
        assert_eq!(checks.len(), 3);
        assert!(compute_status_replays(&multi_scratch, &multi_map).is_empty());

        // Case 4: Destination holds multiple entries for owner `b` (dns, tls) while source
        // replays one entry for `b` (tls): must NOT overwrite `dns`!
        let single_b_map = BTreeMap::from([(
            cr_key.clone(),
            json!({
                "checks": [
                    {"controllerName": "b", "probe": "tls", "ok": true}
                ]
            }),
        )]);
        let mut dst_multi_scratch = ClusterSnapshot::default();
        dst_multi_scratch.insert(StoredObject::new(
            cr_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps"},
                "status": {
                    "checks": [
                        {"controllerName": "b", "probe": "dns", "ok": true},
                        {"controllerName": "b", "probe": "tls", "ok": false}
                    ]
                }
            }),
        ));
        let patches = compute_status_replays(&dst_multi_scratch, &single_b_map);
        assert_eq!(patches.len(), 1);
        let mut obj = dst_multi_scratch.get(&cr_key).expect("cr").clone();
        apply_status_replay_with_slice_keys(&mut obj.raw, &patches[0].status_fragment, &slice_keys);
        dst_multi_scratch.insert(obj);
        let checks = dst_multi_scratch.get(&cr_key).expect("cr").raw["status"]["checks"]
            .as_array()
            .expect("checks");
        assert!(
            checks
                .iter()
                .any(|e| e["probe"] == "dns" && e["ok"] == true),
            "existing `dns` entry for owner `b` must not be clobbered"
        );
        assert!(
            checks
                .iter()
                .any(|e| e["probe"] == "tls" && e["ok"] == true),
            "replayed `tls` entry must be present"
        );
        assert!(compute_status_replays(&dst_multi_scratch, &single_b_map).is_empty());

        // Case 5: Mixed owners in source — owner `c` has two entries while owner `b` has
        // one unique update: `b` MUST still upsert in place (False -> True) without duplicating!
        let mixed_map = BTreeMap::from([(
            cr_key.clone(),
            json!({
                "checks": [
                    {"controllerName": "b", "type": "Ready", "status": "True"},
                    {"controllerName": "c", "probe": "dns", "ok": true},
                    {"controllerName": "c", "probe": "tls", "ok": true}
                ]
            }),
        )]);
        let mut mixed_scratch = ClusterSnapshot::default();
        mixed_scratch.insert(StoredObject::new(
            cr_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps"},
                "status": {
                    "checks": [
                        {"controllerName": "b", "type": "Ready", "status": "False"}
                    ]
                }
            }),
        ));
        let patches = compute_status_replays(&mixed_scratch, &mixed_map);
        assert_eq!(patches.len(), 1);
        let mut obj = mixed_scratch.get(&cr_key).expect("cr").clone();
        apply_status_replay_with_slice_keys(&mut obj.raw, &patches[0].status_fragment, &slice_keys);
        mixed_scratch.insert(obj);
        let checks = mixed_scratch.get(&cr_key).expect("cr").raw["status"]["checks"]
            .as_array()
            .expect("checks");
        assert_eq!(
            checks.len(),
            3,
            "owner `b` must upsert in place while both `c` entries are appended"
        );
        assert_eq!(
            checks.iter().filter(|e| e["controllerName"] == "b").count(),
            1
        );
        assert_eq!(
            checks
                .iter()
                .find(|e| e["controllerName"] == "b")
                .expect("b")["status"],
            "True"
        );
        assert!(compute_status_replays(&mixed_scratch, &mixed_map).is_empty());

        // Case 6: Multiple SharedSliceByField rules with distinct discriminator fields
        // (`controllerName` OR `owner`) match entries carrying either field independently.
        let or_keys = BTreeMap::from([(
            vec!["checks".to_string()],
            BTreeSet::from(["controllerName".to_string(), "owner".to_string()]),
        )]);
        let or_map = BTreeMap::from([(
            cr_key.clone(),
            json!({
                "checks": [
                    {"controllerName": "b", "status": "True"},
                    {"owner": "c", "status": "True"}
                ]
            }),
        )]);
        let mut or_scratch = ClusterSnapshot::default();
        or_scratch.insert(StoredObject::new(
            cr_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps"},
                "status": {
                    "checks": [
                        {"controllerName": "b", "status": "False"},
                        {"owner": "c", "status": "False"}
                    ]
                }
            }),
        ));
        let patches = compute_status_replays(&or_scratch, &or_map);
        let mut obj = or_scratch.get(&cr_key).expect("cr").clone();
        apply_status_replay_with_slice_keys(&mut obj.raw, &patches[0].status_fragment, &or_keys);
        or_scratch.insert(obj);
        let checks = or_scratch.get(&cr_key).expect("cr").raw["status"]["checks"]
            .as_array()
            .expect("checks");
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().all(|e| e["status"] == "True"));
        assert!(compute_status_replays(&or_scratch, &or_map).is_empty());
    }

    #[test]
    fn upserts_gateway_listeners_and_pod_container_statuses_by_name() {
        let gw_key = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
            "infra",
            "edge",
        );
        let replay_map = BTreeMap::from([(
            gw_key.clone(),
            json!({
                "listeners": [
                    {"name": "http", "attachedRoutes": 2}
                ]
            }),
        )]);
        let mut scratch = ClusterSnapshot::default();
        scratch.insert(StoredObject::new(
            gw_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "infra"},
                "status": {
                    "listeners": [
                        {"name": "http", "attachedRoutes": 0},
                        {"name": "https", "attachedRoutes": 1}
                    ]
                }
            }),
        ));
        let patches = compute_status_replays(&scratch, &replay_map);
        assert_eq!(patches.len(), 1);
        let mut obj = scratch.get(&gw_key).expect("gw").clone();
        apply_status_replay(&mut obj.raw, &patches[0].status_fragment);
        scratch.insert(obj);
        let listeners = scratch.get(&gw_key).expect("gw").raw["status"]["listeners"]
            .as_array()
            .expect("listeners");
        assert_eq!(
            listeners.len(),
            2,
            "existing `http` listener must upsert in place without duplicating key `name`"
        );
        assert_eq!(
            listeners
                .iter()
                .find(|l| l["name"] == "http")
                .expect("http")["attachedRoutes"],
            2
        );
        assert!(compute_status_replays(&scratch, &replay_map).is_empty());
    }
}
