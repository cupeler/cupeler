//! Environment-owned `.status` replay stub.
//!
//! A scratch sandbox contains no `kubelet` or cloud LB controller. When the
//! shadow operator creates a child resource (e.g., `Service`), this stub replays
//! the matching environment-owned `.status` fragment captured from prod so
//! status-dependent reconcilers can finish converging.

use std::collections::BTreeMap;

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

fn list_map_key_match(field: Option<&str>, existing: &Value, item: &Value) -> bool {
    let (Some(eo), Some(io)) = (existing.as_object(), item.as_object()) else {
        return false;
    };
    if field == Some("conditions")
        || (eo.contains_key("type")
            && io.contains_key("type")
            && eo.contains_key("status")
            && io.contains_key("status"))
    {
        return eo.get("type").is_some() && eo.get("type") == io.get("type");
    }
    if field == Some("parents")
        || (eo.contains_key("controllerName") && io.contains_key("controllerName"))
    {
        if eo.get("controllerName") != io.get("controllerName") {
            return false;
        }
        return match (eo.get("parentRef"), io.get("parentRef")) {
            (Some(ep), Some(ip)) => ep == ip,
            (None, None) => true,
            _ => false,
        };
    }
    if let (Some(et), Some(it)) = (eo.get("type"), io.get("type")) {
        if let (Some(ev), Some(iv)) = (eo.get("value"), io.get("value")) {
            return et == it && ev == iv;
        }
        if let (Some(ea), Some(ia)) = (eo.get("address"), io.get("address")) {
            return et == it && ea == ia;
        }
        if !eo.contains_key("value")
            && !io.contains_key("value")
            && !eo.contains_key("address")
            && !io.contains_key("address")
        {
            return et == it;
        }
        return false;
    }
    if let (Some(en), Some(in_)) = (eo.get("name"), io.get("name")) {
        return en == in_;
    }
    if let (Some(eip), Some(iip)) = (eo.get("ip"), io.get("ip")) {
        return eip == iip;
    }
    if let (Some(eh), Some(ih)) = (eo.get("hostname"), io.get("hostname")) {
        return eh == ih;
    }
    false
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

fn deep_merge_field(dst: &mut Value, src: &Value, field: Option<&str>) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                deep_merge_field(
                    d.entry(k.clone()).or_insert(Value::Null),
                    v,
                    Some(k.as_str()),
                );
            }
        }
        (Value::Array(d), Value::Array(s)) => {
            for item in s {
                if let Some(existing) = d.iter_mut().find(|ex| list_map_key_match(field, ex, item))
                {
                    deep_merge_field(existing, item, None);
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

/// Deep-merges `fragment` into `target["status"]`.
pub fn apply_status_replay(target: &mut Value, fragment: &Value) {
    let Some(obj) = target.as_object_mut() else {
        return;
    };
    let status = obj
        .entry("status".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    deep_merge_field(status, fragment, None);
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
}
