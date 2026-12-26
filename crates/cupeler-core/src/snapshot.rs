//! Snapshot representations of live or scratch Kubernetes cluster state.

use std::collections::BTreeMap;

use cupeler_types::ObjectKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Scalar value inside a Kubernetes `FieldsV1` associative list key (`k:{...}`).
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListKeyScalar {
    /// JSON string value (for example `"name": "sidecar"`).
    String(String),
    /// Signed integer value (for example `"containerPort": 8080`).
    Int(i64),
    /// Unsigned integer value.
    Uint(u64),
    /// Boolean value.
    Bool(bool),
}

impl ListKeyScalar {
    /// Parses a scalar JSON key attribute value from a `FieldsV1` `k:{...}` selector.
    #[must_use]
    pub fn from_json(v: &Value) -> Option<Self> {
        if let Some(s) = v.as_str() {
            return Some(Self::String(s.to_string()));
        }
        if let Some(n) = v.as_i64() {
            return Some(Self::Int(n));
        }
        if let Some(n) = v.as_u64() {
            return Some(Self::Uint(n));
        }
        v.as_bool().map(Self::Bool)
    }

    /// Returns `true` if `v` matches this scalar key attribute value.
    #[must_use]
    pub fn matches_json(&self, v: &Value) -> bool {
        match self {
            Self::String(s) => v.as_str() == Some(s.as_str()),
            Self::Int(n) => v.as_i64() == Some(*n),
            Self::Uint(n) => v.as_u64() == Some(*n),
            Self::Bool(b) => v.as_bool() == Some(*b),
        }
    }
}

/// Segment in a `FieldsV1` object path supporting map/struct fields (`f:`),
/// associative keyed list elements (`k:{...}`), and atomic set values (`v:...`).
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldPathSegment {
    /// Map or struct field (`f:<name>`).
    Field(String),
    /// Associative list item selector (`k:{"name":"sidecar"}`).
    ListKey(BTreeMap<String, ListKeyScalar>),
    /// Set-list scalar value selector (`v:"op.io/fin"`), used for example by `metadata.finalizers`.
    SetValue(ListKeyScalar),
}

impl FieldPathSegment {
    /// Constructs a field segment (`f:<name>`).
    #[must_use]
    pub fn field(name: impl Into<String>) -> Self {
        Self::Field(name.into())
    }

    /// Returns the field name if this segment is a [`FieldPathSegment::Field`].
    #[must_use]
    pub fn as_field(&self) -> Option<&str> {
        match self {
            Self::Field(name) => Some(name.as_str()),
            Self::ListKey(_) | Self::SetValue(_) => None,
        }
    }

    /// Parses a Kubernetes `FieldsV1` selector key (`f:...`, `k:{...}`, or `v:...`).
    ///
    /// Unsupported positional selectors (`i:...`) return `None` so callers never
    /// widen ownership to an entire list.
    #[must_use]
    pub fn parse_fields_v1_key(key: &str) -> Option<Self> {
        if let Some(field) = key.strip_prefix("f:") {
            return Some(Self::Field(field.to_string()));
        }
        if let Some(raw_json) = key.strip_prefix("k:") {
            let map = serde_json::from_str::<serde_json::Map<String, Value>>(raw_json).ok()?;
            if map.is_empty() {
                return None;
            }
            let mut keys = BTreeMap::new();
            for (k, v) in map {
                let scalar = ListKeyScalar::from_json(&v)?;
                keys.insert(k, scalar);
            }
            return Some(Self::ListKey(keys));
        }
        if let Some(raw_json) = key.strip_prefix("v:") {
            let val: Value = serde_json::from_str(raw_json).ok()?;
            let scalar = ListKeyScalar::from_json(&val)?;
            return Some(Self::SetValue(scalar));
        }
        None
    }

    /// Returns `true` when `item` is a JSON object whose fields match all key
    /// attributes in `keys`.
    #[must_use]
    pub fn matches_list_item(keys: &BTreeMap<String, ListKeyScalar>, item: &Value) -> bool {
        item.as_object().is_some_and(|obj| {
            keys.iter()
                .all(|(k, expected)| obj.get(k).is_some_and(|v| expected.matches_json(v)))
        })
    }
}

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

    /// Returns parsed `metadata.ownerReferences`, preserving valid entries even if
    /// another entry is malformed.
    #[must_use]
    pub fn owner_references(&self) -> Vec<OwnerRefSummary> {
        let Some(entries) = self
            .raw
            .pointer("/metadata/ownerReferences")
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        entries
            .iter()
            .filter_map(|item| OwnerRefSummary::deserialize(item).ok())
            .collect()
    }

    /// Returns `true` if `metadata.ownerReferences` is present and contains any
    /// malformed entry (or is not a JSON array).
    #[must_use]
    pub fn has_malformed_owner_references(&self) -> bool {
        let Some(val) = self.raw.pointer("/metadata/ownerReferences") else {
            return false;
        };
        if val.is_null() {
            return false;
        }
        let Some(entries) = val.as_array() else {
            return true;
        };
        entries
            .iter()
            .any(|item| OwnerRefSummary::deserialize(item).is_err())
    }

    /// Yields `metadata.ownerReferences[].uid` string slices without allocating.
    pub fn owner_uids(&self) -> impl Iterator<Item = &str> {
        self.raw
            .pointer("/metadata/ownerReferences")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("uid").and_then(Value::as_str))
    }

    /// Yields `metadata.managedFields[].manager` string slices without allocating.
    pub fn managers(&self) -> impl Iterator<Item = &str> {
        self.raw
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get("manager").and_then(Value::as_str))
    }

    /// Returns distinct `metadata.managedFields[].manager` names in order.
    #[must_use]
    pub fn managed_field_managers(&self) -> Vec<String> {
        let mut out = Vec::new();
        for mgr in self.managers() {
            if !out.iter().any(|existing| existing == mgr) {
                out.push(mgr.to_string());
            }
        }
        out
    }

    /// Extracts a `fieldsV1` path -> manager map from `metadata.managedFields`
    /// for detecting SSA field-level write wars even when `generation` advances.
    #[must_use]
    pub fn managed_field_path_owners(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let Some(entries) = self
            .raw
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
        else {
            return out;
        };
        for entry in entries {
            let Some(mgr) = entry.get("manager").and_then(Value::as_str) else {
                continue;
            };
            let Some(fields) = entry.get("fieldsV1").and_then(Value::as_object) else {
                continue;
            };
            collect_fields_v1("", fields, mgr, &mut |path, owner| {
                out.insert(path, owner.to_string());
            });
        }
        out
    }

    /// Extracts a `fieldsV1` path -> set of all managers map from
    /// `metadata.managedFields` so co-owned SSA fields retain every owner.
    #[must_use]
    pub fn managed_field_path_all_owners(
        &self,
    ) -> BTreeMap<String, std::collections::BTreeSet<String>> {
        let mut out: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
        let Some(entries) = self
            .raw
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
        else {
            return out;
        };
        for entry in entries {
            let Some(mgr) = entry.get("manager").and_then(Value::as_str) else {
                continue;
            };
            let Some(fields) = entry.get("fieldsV1").and_then(Value::as_object) else {
                continue;
            };
            collect_fields_v1("", fields, mgr, &mut |path, owner| {
                out.entry(path).or_default().insert(owner.to_string());
            });
        }
        out
    }

    /// Extracts `(manager, path)` pairs for non-status fields owned in
    /// `metadata.managedFields[].fieldsV1`, preserving dots inside label or
    /// annotation keys and keyed associative list items (`k:{...}`).
    #[must_use]
    pub fn managed_non_status_field_paths(&self) -> Vec<(String, Vec<FieldPathSegment>)> {
        let mut out = Vec::new();
        let Some(entries) = self
            .raw
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
        else {
            return out;
        };
        for entry in entries {
            let Some(mgr) = entry.get("manager").and_then(Value::as_str) else {
                continue;
            };
            if mgr.is_empty() {
                continue;
            }
            for path in extract_non_status_entry_paths(entry) {
                out.push((mgr.to_string(), path));
            }
        }
        out
    }

    /// Looks up a single label value under `metadata.labels` without allocating.
    #[must_use]
    pub fn label(&self, key: &str) -> Option<&str> {
        self.raw
            .pointer("/metadata/labels")
            .and_then(Value::as_object)
            .and_then(|m| m.get(key))
            .and_then(Value::as_str)
    }

    /// Looks up a single annotation value under `metadata.annotations` without allocating.
    #[must_use]
    pub fn annotation(&self, key: &str) -> Option<&str> {
        self.raw
            .pointer("/metadata/annotations")
            .and_then(Value::as_object)
            .and_then(|m| m.get(key))
            .and_then(Value::as_str)
    }

    /// Returns `metadata.labels` as a map without cloning the underlying JSON tree.
    #[must_use]
    pub fn labels(&self) -> BTreeMap<String, String> {
        self.raw
            .pointer("/metadata/labels")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns `metadata.annotations` as a map without cloning the underlying JSON tree.
    #[must_use]
    pub fn annotations(&self) -> BTreeMap<String, String> {
        self.raw
            .pointer("/metadata/annotations")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn collect_fields_v1(
    prefix: &str,
    map: &serde_json::Map<String, Value>,
    mgr: &str,
    record: &mut impl FnMut(String, &str),
) {
    for (k, v) in map {
        if k == "." {
            continue;
        }
        let path = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        let has_child_selectors = v
            .as_object()
            .is_some_and(|sub| sub.keys().any(|ck| ck != "."));
        if has_child_selectors {
            if let Some(sub) = v.as_object() {
                collect_fields_v1(&path, sub, mgr, record);
            }
        } else {
            record(path, mgr);
        }
    }
}

pub(crate) fn extract_non_status_entry_paths(entry: &Value) -> Vec<Vec<FieldPathSegment>> {
    let mut out = Vec::new();
    if entry.get("subresource").and_then(Value::as_str) == Some("status") {
        return out;
    }
    let Some(fields) = entry.get("fieldsV1").and_then(Value::as_object) else {
        return out;
    };
    let mut prefix = Vec::new();
    collect_non_status_paths(&mut prefix, fields, 0, &mut out);
    out
}

fn collect_non_status_paths(
    prefix: &mut Vec<FieldPathSegment>,
    map: &serde_json::Map<String, Value>,
    depth: usize,
    out: &mut Vec<Vec<FieldPathSegment>>,
) {
    for (k, v) in map {
        if k == "." {
            continue;
        }
        if depth == 0 && k == "f:status" {
            continue;
        }
        let Some(seg) = FieldPathSegment::parse_fields_v1_key(k) else {
            continue;
        };
        prefix.push(seg);
        let has_child_selectors = v
            .as_object()
            .is_some_and(|sub| sub.keys().any(|ck| ck != "."));
        if has_child_selectors {
            if let Some(sub) = v.as_object() {
                collect_non_status_paths(prefix, sub, depth + 1, out);
            }
        } else {
            out.push(prefix.clone());
        }
        prefix.pop();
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

    /// Computes a deterministic 128-bit digest of all objects in the snapshot.
    ///
    /// Adding, removing, or modifying any object (including metadata, spec, or
    /// status) produces a distinct 32-character hex digest.
    #[must_use]
    pub fn digest(&self) -> String {
        use crate::hash::DeterministicHasherExt;
        let mut hasher = crate::hash::DeterministicHasher::new();
        hasher.write_usize(self.objects.len());
        for (key, obj) in &self.objects {
            hasher.write_object_key(key);
            hasher.write_str(obj.resource_version().unwrap_or(""));
            hasher.write_json(&obj.raw);
        }
        hasher.finish_hex()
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

    #[test]
    fn snapshot_digest_is_deterministic_and_sensitive_to_changes() {
        let key_a = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "a");
        let key_b = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "b");

        let obj_a1 = StoredObject::new(
            key_a.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "a", "namespace": "apps", "resourceVersion": "1"},
                "data": {"k": "1"}
            }),
        );
        let obj_a2 = StoredObject::new(
            key_a,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "a", "namespace": "apps", "resourceVersion": "2"},
                "data": {"k": "2"}
            }),
        );
        let obj_b = StoredObject::new(
            key_b.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "b", "namespace": "apps", "resourceVersion": "1"},
                "data": {}
            }),
        );

        let mut s1 = ClusterSnapshot::default();
        s1.insert(obj_a1);
        let d_base = s1.digest();
        assert_eq!(d_base.len(), 32);
        assert_eq!(d_base, s1.digest());

        let mut s_mod = s1.clone();
        s_mod.insert(obj_b);
        assert_ne!(d_base, s_mod.digest());

        s_mod.remove(&key_b);
        assert_eq!(d_base, s_mod.digest());

        s_mod.insert(obj_a2);
        assert_ne!(d_base, s_mod.digest());
    }

    #[test]
    fn borrowing_accessors_and_malformed_owner_references_work() {
        let key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "svc");
        let obj = StoredObject::new(
            key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "svc",
                    "namespace": "apps",
                    "labels": {"app": "web"},
                    "annotations": {"note": "v1"},
                    "ownerReferences": [
                        {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "name": "cm",
                            "uid": "cm-1",
                            "controller": true
                        },
                        {"kind": "BrokenMissingFields"}
                    ],
                    "managedFields": [
                        {
                            "manager": "op-a",
                            "fieldsV1": {
                                "f:spec": {
                                    "f:type": {},
                                    "f:containers": {
                                        ".": {},
                                        "k:{\"name\":\"sidecar\"}": {
                                            ".": {},
                                            "f:image": {}
                                        }
                                    }
                                },
                                "f:metadata": {
                                    "f:labels": {"f:app.kubernetes.io/role": {}},
                                    "f:finalizers": {
                                        ".": {},
                                        "v:\"op.io/finalizer\"": {}
                                    }
                                },
                                "f:status": {".": {}}
                            }
                        },
                        {
                            "manager": "op-status",
                            "subresource": "status",
                            "fieldsV1": {"f:loadBalancer": {}}
                        }
                    ]
                }
            }),
        );

        assert!(obj.has_malformed_owner_references());
        let refs = obj.owner_references();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].uid, "cm-1");
        assert_eq!(obj.owner_uids().collect::<Vec<_>>(), vec!["cm-1"]);
        assert_eq!(obj.label("app"), Some("web"));
        assert_eq!(obj.annotation("note"), Some("v1"));
        assert_eq!(
            obj.managers().collect::<Vec<_>>(),
            vec!["op-a", "op-status"]
        );
        let path_owners = obj.managed_field_path_owners();
        assert!(!path_owners.is_empty());
        let non_status_paths = obj.managed_non_status_field_paths();
        assert!(non_status_paths.contains(&(
            "op-a".to_string(),
            vec![
                FieldPathSegment::field("spec"),
                FieldPathSegment::field("type"),
            ]
        )));
        assert!(non_status_paths.contains(&(
            "op-a".to_string(),
            vec![
                FieldPathSegment::field("metadata"),
                FieldPathSegment::field("labels"),
                FieldPathSegment::field("app.kubernetes.io/role"),
            ]
        )));
        assert!(non_status_paths.contains(&(
            "op-a".to_string(),
            vec![
                FieldPathSegment::field("spec"),
                FieldPathSegment::field("containers"),
                FieldPathSegment::ListKey(BTreeMap::from([(
                    "name".to_string(),
                    ListKeyScalar::String("sidecar".to_string()),
                )])),
                FieldPathSegment::field("image"),
            ]
        )));
        assert!(!non_status_paths.iter().any(|(_, p)| {
            p == &vec![
                FieldPathSegment::field("spec"),
                FieldPathSegment::field("containers"),
            ] || p
                == &vec![
                    FieldPathSegment::field("metadata"),
                    FieldPathSegment::field("finalizers"),
                ]
        }));
        assert!(!non_status_paths.iter().any(|(m, p)| m == "op-status"
            || p.first().and_then(FieldPathSegment::as_field) == Some("status")));
    }
}
