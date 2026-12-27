//! Environment-owned `.status` replay stub adapter for `cupeler`, delegating
//! to [`cupeler_kine_harness::replay`].

use std::collections::BTreeMap;

use cupeler_core::model_conv::{from_model_object_key, to_model_object_key};
use cupeler_core::snapshot::ClusterSnapshot;
use cupeler_types::ObjectKey;
use serde_json::Value;

pub use cupeler_kine_harness::replay::{apply_status_replay, apply_status_replay_with_slice_keys};

/// Status patch to apply to a scratch cluster object's `/status` subresource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusReplayPatch {
    /// Target object in the scratch `kube-apiserver`.
    pub key: ObjectKey,
    /// Fragment to deep-merge into `.status`.
    pub status_fragment: Value,
}

/// Computes `/status` replay patches for scratch objects whose saved
/// environment-owned `.status` has not yet been applied.
#[must_use]
pub fn compute_status_replays(
    scratch_current: &ClusterSnapshot,
    replay_map: &BTreeMap<ObjectKey, Value>,
) -> Vec<StatusReplayPatch> {
    let mut model_snapshot = cupeler_k8s_model::ClusterSnapshot::default();
    for obj in scratch_current.objects.values() {
        model_snapshot.insert(cupeler_k8s_model::StoredObject {
            key: to_model_object_key(&obj.key),
            api_version: obj.api_version.clone(),
            kind: obj.kind.clone(),
            raw: obj.raw.clone(),
        });
    }
    let model_map: BTreeMap<cupeler_k8s_model::ObjectKey, Value> = replay_map
        .iter()
        .map(|(k, v)| (to_model_object_key(k), v.clone()))
        .collect();

    cupeler_kine_harness::replay::compute_status_replays(&model_snapshot, &model_map)
        .into_iter()
        .map(|p| StatusReplayPatch {
            key: from_model_object_key(&p.key),
            status_fragment: p.status_fragment,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_core::snapshot::StoredObject;
    use cupeler_types::GvrSelector;
    use serde_json::json;

    #[test]
    fn replays_missing_load_balancer_status_via_kine_harness() {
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
        assert_eq!(patches[0].key, svc_key);
        let mut obj = scratch.get(&svc_key).expect("svc").clone();
        apply_status_replay(&mut obj.raw, &patches[0].status_fragment);
        scratch.insert(obj);
        assert!(compute_status_replays(&scratch, &replay_map).is_empty());
    }
}
