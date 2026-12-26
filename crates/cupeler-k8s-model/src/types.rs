//! Reusable Kubernetes addressing, rule, `FieldsV1` path, and snapshot types.
//!
//! These mirror the wire representation of the corresponding `cupeler-types`
//! and `cupeler-core` structures without pulling `schemars`, `k8s-openapi`, or
//! `kube` into default crate builds.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::hash_ext::{DeterministicHasher, DeterministicHasherExt};

/// Identifies a Kubernetes Group-Version-Resource tuple.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "camelCase")]
pub struct GvrSelector {
    /// API group (empty string `""` for the core `v1` group).
    #[serde(default)]
    pub group: String,
    /// API version (for example `"v1"` or `"v1alpha1"`).
    pub version: String,
    /// Plural resource name (for example `"services"` or `"tcproutes"`).
    pub resource: String,
}

impl GvrSelector {
    /// Constructs a core-group (`""`) [`GvrSelector`].
    #[must_use]
    pub fn core(version: impl Into<String>, resource: impl Into<String>) -> Self {
        Self {
            group: String::new(),
            version: version.into(),
            resource: resource.into(),
        }
    }

    /// Constructs a named-group [`GvrSelector`].
    #[must_use]
    pub fn new(
        group: impl Into<String>,
        version: impl Into<String>,
        resource: impl Into<String>,
    ) -> Self {
        Self {
            group: group.into(),
            version: version.into(),
            resource: resource.into(),
        }
    }

    /// Returns `true` when this GVR belongs to the core (`""`) API group.
    #[must_use]
    pub fn is_core(&self) -> bool {
        self.group.is_empty()
    }

    /// Returns the Kubernetes `apiVersion` string (`"v1"` or `"<group>/<version>"`).
    #[must_use]
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.clone()
        } else {
            format!("{}/{}", self.group, self.version)
        }
    }
}

impl fmt::Display for GvrSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            write!(f, "core/{}/{}", self.version, self.resource)
        } else {
            write!(f, "{}/{}/{}", self.group, self.version, self.resource)
        }
    }
}

/// Unique Kubernetes object address in a cluster snapshot.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "camelCase")]
pub struct ObjectKey {
    /// Group-Version-Resource of the object.
    pub gvr: GvrSelector,
    /// Object namespace, or `None` for cluster-scoped objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Object `metadata.name`.
    pub name: String,
}

impl ObjectKey {
    /// Constructs a namespaced [`ObjectKey`].
    #[must_use]
    pub fn namespaced(
        gvr: GvrSelector,
        namespace: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            gvr,
            namespace: Some(namespace.into()),
            name: name.into(),
        }
    }

    /// Constructs a cluster-scoped [`ObjectKey`].
    #[must_use]
    pub fn cluster(gvr: GvrSelector, name: impl Into<String>) -> Self {
        Self {
            gvr,
            namespace: None,
            name: name.into(),
        }
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.namespace {
            Some(ns) => write!(f, "{}:{}/{}", self.gvr, ns, self.name),
            None => write!(f, "{}:{}", self.gvr, self.name),
        }
    }
}

/// Strip strategy used by a [`StatusStripRule`].
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub enum StatusStripKind {
    /// Strip the entire `.status` object on matching resources.
    #[default]
    WholeStatus,
    /// Strip only elements where `field == value` inside `slice_path`.
    SharedSliceByField,
}

/// Rule defining how controller-owned `.status` is stripped from oracle seeds.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "camelCase")]
pub struct StatusStripRule {
    /// Strip strategy (`WholeStatus` or `SharedSliceByField`).
    #[serde(default)]
    pub kind: StatusStripKind,
    /// Target Group-Version-Resource whose `.status` is stripped.
    pub gvr: GvrSelector,
    /// Path segments from object root to the slice (e.g. `["status", "parents"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slice_path: Vec<String>,
    /// Field name inside each array element (e.g. `"controllerName"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Expected field string value owned by the target controller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl StatusStripRule {
    /// Constructs a [`StatusStripRule`] stripping all of `.status` on `gvr`.
    #[must_use]
    pub fn whole_status(gvr: GvrSelector) -> Self {
        Self {
            kind: StatusStripKind::WholeStatus,
            gvr,
            slice_path: Vec::new(),
            field: None,
            value: None,
        }
    }

    /// Constructs a [`StatusStripRule`] stripping elements matching `field == value`
    /// inside `slice_path` on `gvr`.
    #[must_use]
    pub fn shared_slice_by_field(
        gvr: GvrSelector,
        slice_path: Vec<String>,
        field: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            kind: StatusStripKind::SharedSliceByField,
            gvr,
            slice_path,
            field: Some(field.into()),
            value: Some(value.into()),
        }
    }
}

/// JSON path ignored during canonical observable comparisons (e.g. webhook-injected fields).
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "camelCase")]
pub struct IgnorePathRule {
    /// Optional resource filter (`None` applies to all resources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gvr: Option<GvrSelector>,
    /// Path segments from the object root (e.g. `["metadata", "annotations", "sidecar.istio.io/status"]`).
    pub path: Vec<String>,
}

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
            let map = serde_json::from_str::<Map<String, Value>>(raw_json).ok()?;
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
    pub fn managed_field_path_all_owners(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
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
    map: &Map<String, Value>,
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

fn extract_non_status_entry_paths(entry: &Value) -> Vec<Vec<FieldPathSegment>> {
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
    map: &Map<String, Value>,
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
        let mut hasher = DeterministicHasher::new();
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
    use serde_json::json;

    #[test]
    fn gvr_and_object_key_helpers_and_display() {
        let core_svc = GvrSelector::core("v1", "services");
        assert!(core_svc.is_core());
        assert_eq!(core_svc.api_version(), "v1");
        assert_eq!(core_svc.to_string(), "core/v1/services");

        let dep = GvrSelector::new("apps", "v1", "deployments");
        assert!(!dep.is_core());
        assert_eq!(dep.api_version(), "apps/v1");
        assert_eq!(dep.to_string(), "apps/v1/deployments");

        let ns_key = ObjectKey::namespaced(core_svc.clone(), "apps", "web");
        assert_eq!(ns_key.to_string(), "core/v1/services:apps/web");

        let cluster_key = ObjectKey::cluster(GvrSelector::core("v1", "nodes"), "node-1");
        assert_eq!(cluster_key.to_string(), "core/v1/nodes:node-1");
        assert!(ns_key != cluster_key);
    }

    #[test]
    fn wire_format_matches_cupeler_types() {
        let gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let gvr_json = serde_json::to_value(&gvr).expect("serialize gvr");
        let ct_gvr: cupeler_types::GvrSelector =
            serde_json::from_value(gvr_json).expect("deserialize cupeler_types gvr");
        assert_eq!(ct_gvr.group, gvr.group);
        assert_eq!(ct_gvr.version, gvr.version);
        assert_eq!(ct_gvr.resource, gvr.resource);

        let key = ObjectKey::namespaced(gvr.clone(), "apps", "r1");
        let key_json = serde_json::to_value(&key).expect("serialize key");
        let ct_key: cupeler_types::ObjectKey =
            serde_json::from_value(key_json).expect("deserialize cupeler_types key");
        assert_eq!(ct_key.namespace, key.namespace);
        assert_eq!(ct_key.name, key.name);

        let rule = StatusStripRule::shared_slice_by_field(
            gvr.clone(),
            vec!["status".into(), "parents".into()],
            "controllerName",
            "example.io/ctrl",
        );
        let rule_json = serde_json::to_value(&rule).expect("serialize rule");
        let ct_rule: cupeler_types::StatusStripRule =
            serde_json::from_value(rule_json).expect("deserialize cupeler_types rule");
        assert_eq!(ct_rule.slice_path, rule.slice_path);
        assert_eq!(ct_rule.field, rule.field);
        assert_eq!(ct_rule.value, rule.value);

        let whole = StatusStripRule::whole_status(gvr.clone());
        assert_eq!(whole.kind, StatusStripKind::WholeStatus);
        assert!(whole.slice_path.is_empty());

        let ignore = IgnorePathRule {
            gvr: Some(gvr),
            path: vec!["metadata".into(), "annotations".into(), "foo".into()],
        };
        let ignore_json = serde_json::to_value(&ignore).expect("serialize ignore");
        let ct_ignore: cupeler_types::IgnorePathRule =
            serde_json::from_value(ignore_json).expect("deserialize cupeler_types ignore");
        assert_eq!(ct_ignore.path, ignore.path);
    }

    #[test]
    fn list_key_scalar_and_field_path_segment_parsing() {
        assert_eq!(
            ListKeyScalar::from_json(&json!("sidecar")),
            Some(ListKeyScalar::String("sidecar".into()))
        );
        assert_eq!(
            ListKeyScalar::from_json(&json!(-5)),
            Some(ListKeyScalar::Int(-5))
        );
        assert_eq!(
            ListKeyScalar::from_json(&json!(u64::MAX)),
            Some(ListKeyScalar::Uint(u64::MAX))
        );
        assert_eq!(
            ListKeyScalar::from_json(&json!(true)),
            Some(ListKeyScalar::Bool(true))
        );
        assert_eq!(ListKeyScalar::from_json(&json!(null)), None);

        assert!(ListKeyScalar::String("a".into()).matches_json(&json!("a")));
        assert!(!ListKeyScalar::String("a".into()).matches_json(&json!("b")));
        assert!(ListKeyScalar::Int(-5).matches_json(&json!(-5)));
        assert!(ListKeyScalar::Uint(u64::MAX).matches_json(&json!(u64::MAX)));
        assert!(ListKeyScalar::Bool(false).matches_json(&json!(false)));

        let f = FieldPathSegment::parse_fields_v1_key("f:spec").expect("field");
        assert_eq!(f, FieldPathSegment::field("spec"));
        assert_eq!(f.as_field(), Some("spec"));

        let k = FieldPathSegment::parse_fields_v1_key(r#"k:{"name":"sidecar","port":80}"#)
            .expect("list key");
        assert_eq!(k.as_field(), None);
        if let FieldPathSegment::ListKey(keys) = &k {
            assert!(FieldPathSegment::matches_list_item(
                keys,
                &json!({"name": "sidecar", "port": 80, "extra": true})
            ));
            assert!(!FieldPathSegment::matches_list_item(
                keys,
                &json!({"name": "sidecar", "port": 81})
            ));
        } else {
            panic!("expected ListKey");
        }

        assert_eq!(FieldPathSegment::parse_fields_v1_key("k:{}"), None);
        assert_eq!(FieldPathSegment::parse_fields_v1_key("i:0"), None);
        assert_eq!(
            FieldPathSegment::parse_fields_v1_key(r#"v:"op.io/fin""#),
            Some(FieldPathSegment::SetValue(ListKeyScalar::String(
                "op.io/fin".into()
            )))
        );
    }

    #[test]
    fn stored_object_extracts_metadata_and_managed_fields() {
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
                    "ownerReferences": [
                        {
                            "apiVersion": "gateway.networking.k8s.io/v1",
                            "kind": "Gateway",
                            "name": "gw",
                            "uid": "gw-uid-1",
                            "controller": true
                        },
                        {"kind": "Broken"}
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
                                    "f:labels": {"f:app.kubernetes.io/role": {}}
                                },
                                "f:status": {".": {}}
                            }
                        },
                        {
                            "manager": "op-b",
                            "fieldsV1": {"f:spec": {"f:type": {}}}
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

        assert_eq!(obj.uid(), Some("svc-uid-1"));
        assert_eq!(obj.generation(), Some(4));
        assert_eq!(obj.resource_version(), Some("99"));
        assert_eq!(obj.label("app"), Some("demo"));
        assert_eq!(obj.annotation("note"), Some("x"));
        assert_eq!(obj.labels().get("app").map(String::as_str), Some("demo"));
        assert_eq!(obj.annotations().get("note").map(String::as_str), Some("x"));
        assert!(obj.has_malformed_owner_references());
        assert_eq!(obj.owner_references().len(), 1);
        assert_eq!(obj.owner_uids().collect::<Vec<_>>(), vec!["gw-uid-1"]);
        assert_eq!(
            obj.managed_field_managers(),
            vec!["op-a", "op-b", "op-status"]
        );

        let owners = obj.managed_field_path_owners();
        assert_eq!(
            owners.get("f:spec.f:type").map(String::as_str),
            Some("op-b")
        );
        let all_owners = obj.managed_field_path_all_owners();
        assert_eq!(
            all_owners.get("f:spec.f:type"),
            Some(&BTreeSet::from(["op-a".to_string(), "op-b".to_string()]))
        );

        let non_status = obj.managed_non_status_field_paths();
        assert!(non_status.contains(&(
            "op-a".to_string(),
            vec![
                FieldPathSegment::field("spec"),
                FieldPathSegment::field("type"),
            ]
        )));
        assert!(!non_status.iter().any(|(m, p)| m == "op-status"
            || p.first().and_then(FieldPathSegment::as_field) == Some("status")));

        let mut snap = ClusterSnapshot::default();
        snap.insert(obj.clone());
        assert_eq!(snap.get(&key), Some(&obj));
        let d1 = snap.digest();
        assert_eq!(d1.len(), 32);
        assert_eq!(d1, snap.digest());
        assert_eq!(snap.remove(&key), Some(obj));
        assert!(snap.get(&key).is_none());
        assert_ne!(d1, snap.digest());
    }
}
