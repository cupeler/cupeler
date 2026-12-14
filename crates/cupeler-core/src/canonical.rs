//! Volatile-field canonicalization for deterministic snapshot comparison.

use serde_json::{Map, Value};

const VOLATILE_KEYS: &[&str] = &[
    "resourceVersion",
    "managedFields",
    "lastTransitionTime",
    "selfLink",
];

fn canonicalize_inner(
    v: &Value,
    strip_child_identity: bool,
    depth: usize,
    in_top_metadata: bool,
) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                if VOLATILE_KEYS.contains(&k.as_str()) {
                    continue;
                }
                if strip_child_identity
                    && in_top_metadata
                    && matches!(k.as_str(), "uid" | "creationTimestamp")
                {
                    continue;
                }
                let child_in_top_meta = depth == 0 && k == "metadata";
                let canon =
                    canonicalize_inner(val, strip_child_identity, depth + 1, child_in_top_meta);
                if k == "status" {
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
                .map(|elem| canonicalize_inner(elem, strip_child_identity, depth + 1, false))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Strips volatile Kubernetes metadata (`resourceVersion`, `managedFields`,
/// `lastTransitionTime`, `selfLink`, and empty `status`).
///
/// When `is_provisioned_child` is `true`, top-level `metadata.uid` and
/// `metadata.creationTimestamp` are also removed because recreated child
/// objects receive fresh runtime UIDs and timestamps while keeping parent
/// `ownerReferences[].uid`.
#[must_use]
pub fn canonicalize_value(v: &Value, is_provisioned_child: bool) -> Value {
    canonicalize_inner(v, is_provisioned_child, 0, false)
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn normalizes_last_transition_time_inside_conditions() {
        let a = json!({
            "status": {
                "conditions": [
                    {"type": "Ready", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"}
                ]
            }
        });
        let b = json!({
            "status": {
                "conditions": [
                    {"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-14T12:00:00Z"}
                ]
            }
        });
        assert_eq!(canonicalize_value(&a, false), canonicalize_value(&b, false));
    }
}
