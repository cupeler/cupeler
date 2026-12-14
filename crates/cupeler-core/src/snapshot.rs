//! Snapshot representations of live or scratch Kubernetes cluster state.

use std::collections::BTreeMap;

use cupeler_types::ObjectKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Extracted summary of a Kubernetes `metadata.ownerReferences` entry.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OwnerRefSummary {
    /// Owner API version.
    pub api_version: String,
    /// Owner kind.
    pub kind: String,
    /// Owner `metadata.name`.
    pub name: String,
    /// Owner `metadata.uid`.
    pub uid: String,
    /// Whether this owner reference marks the managing controller.
    #[serde(default)]
    pub controller: bool,
}

/// A Kubernetes object stored in a snapshot as raw JSON alongside its key.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoredObject {
    /// Addressing key (`gvr`, `namespace`, `name`).
    pub key: ObjectKey,
    /// Object `apiVersion`.
    pub api_version: String,
    /// Object `kind`.
    pub kind: String,
    /// Raw Kubernetes JSON representation of the object.
    pub raw: Value,
}

impl StoredObject {
    /// Constructs a [`StoredObject`], extracting `apiVersion` and `kind` from `raw`.
    #[must_use]
    pub fn new(key: ObjectKey, raw: Value) -> Self {
        let api_version = raw
            .get("apiVersion")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| key.gvr.api_version());
        let kind = raw
            .get("kind")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| key.gvr.resource.clone());
        Self {
            key,
            api_version,
            kind,
            raw,
        }
    }

    /// Returns `metadata.uid` if present.
    #[must_use]
    pub fn uid(&self) -> Option<&str> {
        self.raw.pointer("/metadata/uid").and_then(Value::as_str)
    }

    /// Returns `metadata.generation` if present.
    #[must_use]
    pub fn generation(&self) -> Option<i64> {
        self.raw
            .pointer("/metadata/generation")
            .and_then(Value::as_i64)
    }

    /// Returns `metadata.resourceVersion` if present.
    #[must_use]
    pub fn resource_version(&self) -> Option<&str> {
        self.raw
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
    }

    /// Returns parsed `metadata.ownerReferences`.
    #[must_use]
    pub fn owner_references(&self) -> Vec<OwnerRefSummary> {
        self.raw
            .pointer("/metadata/ownerReferences")
            .and_then(|v| serde_json::from_value::<Vec<OwnerRefSummary>>(v.clone()).ok())
            .unwrap_or_default()
    }

    /// Returns distinct `metadata.managedFields[].manager` names in order.
    #[must_use]
    pub fn managed_field_managers(&self) -> Vec<String> {
        let Some(entries) = self
            .raw
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries {
            if let Some(mgr) = entry.get("manager").and_then(Value::as_str)
                && !out.iter().any(|existing| existing == mgr)
            {
                out.push(mgr.to_string());
            }
        }
        out
    }

    /// Returns `metadata.labels` as a map.
    #[must_use]
    pub fn labels(&self) -> BTreeMap<String, String> {
        self.raw
            .pointer("/metadata/labels")
            .and_then(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()).ok())
            .unwrap_or_default()
    }

    /// Returns `metadata.annotations` as a map.
    #[must_use]
    pub fn annotations(&self) -> BTreeMap<String, String> {
        self.raw
            .pointer("/metadata/annotations")
            .and_then(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()).ok())
            .unwrap_or_default()
    }
}

/// Deterministic ordered map of objects captured from a cluster.
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClusterSnapshot {
    /// Stored objects indexed by [`ObjectKey`].
    pub objects: BTreeMap<ObjectKey, StoredObject>,
}

impl ClusterSnapshot {
    /// Inserts or replaces an object in the snapshot.
    pub fn insert(&mut self, obj: StoredObject) {
        self.objects.insert(obj.key.clone(), obj);
    }

    /// Looks up an object by [`ObjectKey`].
    #[must_use]
    pub fn get(&self, key: &ObjectKey) -> Option<&StoredObject> {
        self.objects.get(key)
    }

    /// Removes an object by [`ObjectKey`].
    pub fn remove(&mut self, key: &ObjectKey) -> Option<StoredObject> {
        self.objects.remove(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::GvrSelector;
    use serde_json::json;

    #[test]
    fn stored_object_extracts_metadata_fields() {
        let key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "backend");
        let obj = StoredObject::new(
            key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "backend",
                    "namespace": "apps",
                    "uid": "svc-uid-1",
                    "generation": 4,
                    "resourceVersion": "99",
                    "labels": {"app": "demo"},
                    "annotations": {"note": "x"},
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "name": "gw",
                        "uid": "gw-uid-1",
                        "controller": true
                    }],
                    "managedFields": [
                        {"manager": "minkgw-controller", "operation": "Apply"},
                        {"manager": "minkgw-controller", "operation": "Update"},
                        {"manager": "kube-controller-manager", "operation": "Update"}
                    ]
                }
            }),
        );
        assert_eq!(obj.uid(), Some("svc-uid-1"));
        assert_eq!(obj.generation(), Some(4));
        assert_eq!(obj.resource_version(), Some("99"));
        assert_eq!(obj.labels().get("app").map(String::as_str), Some("demo"));
        assert_eq!(obj.annotations().get("note").map(String::as_str), Some("x"));
        assert_eq!(obj.owner_references().len(), 1);
        assert_eq!(obj.owner_references()[0].uid, "gw-uid-1");
        assert_eq!(
            obj.managed_field_managers(),
            vec!["minkgw-controller", "kube-controller-manager"]
        );

        let mut snap = ClusterSnapshot::default();
        snap.insert(obj.clone());
        assert_eq!(snap.get(&key), Some(&obj));
        assert_eq!(snap.remove(&key), Some(obj));
        assert!(snap.get(&key).is_none());
    }
}
