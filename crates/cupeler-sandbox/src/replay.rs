//! Environment-owned `.status` replay stub.
//!
//! A scratch sandbox contains no `kubelet` or cloud LB controller. When the
//! shadow operator creates a child resource (e.g., `Service`), this stub replays
//! the matching environment-owned `.status` fragment captured from prod so
//! status-dependent reconcilers can finish converging.

use std::collections::BTreeMap;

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

fn contains_fragment(existing: &Value, fragment: &Value) -> bool {
    match (existing, fragment) {
        (Value::Object(e), Value::Object(f)) => f
            .iter()
            .all(|(k, v)| e.get(k).is_some_and(|ev| contains_fragment(ev, v))),
        (Value::Array(e), Value::Array(f)) => f
            .iter()
            .all(|fi| e.iter().any(|ei| contains_fragment(ei, fi))),
        (a, b) => a == b,
    }
}

fn deep_merge(dst: &mut Value, src: &Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                deep_merge(d.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (Value::Array(d), Value::Array(s)) => {
            for item in s {
                if !d.iter().any(|existing| contains_fragment(existing, item)) {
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
    deep_merge(status, fragment);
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
}
