//! Shared resource classification, JSON path traversal, and status-ownership
//! index shared across `discovery`, `sanitize`, `diff`, and `remediate`.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{ChildSelector, CupelSpec, GvrSelector, StatusStripKind, StatusStripRule};
use serde_json::Value;

use crate::canonical::canonicalize_status;
use crate::discovery::DiscoveredFootprint;
use crate::sanitize::{SanitizedSeed, apply_status_strip_rule};
use crate::snapshot::{ClusterSnapshot, FieldPathSegment, StoredObject};

/// Returns the canonical `coordination.k8s.io/v1` `leases` [`GvrSelector`].
#[must_use]
pub fn lease_gvr() -> GvrSelector {
    GvrSelector::new("coordination.k8s.io", "v1", "leases")
}

/// Returns `true` for core `v1/namespaces`.
#[must_use]
pub fn is_namespace_gvr(gvr: &GvrSelector) -> bool {
    gvr.group.is_empty() && gvr.version == "v1" && gvr.resource == "namespaces"
}

/// Returns `true` for high-churn coordination/event resources excluded from
/// controller input/output assays (`events` and `leases`).
#[must_use]
pub fn is_noise_resource(group: &str, resource: &str) -> bool {
    (group.is_empty() && resource == "events")
        || (group == "events.k8s.io" && resource == "events")
        || (group == "coordination.k8s.io" && resource == "leases")
}

/// Returns `true` for high-churn [`GvrSelector`]s excluded from diffs.
#[must_use]
pub fn is_noise_gvr(gvr: &GvrSelector) -> bool {
    is_noise_resource(&gvr.group, &gvr.resource)
}

/// Result of classifying whether `prod` object belongs to the target operator
/// as a controller-provisioned child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildOwnership {
    /// Not provisioned by the target operator (keep as input in oracle seed).
    None,
    /// Strongly owned child (via selector or controller ownerReference); eligible for stripping and delete remediation.
    Strong,
    /// Matched solely via explicit `spec.discovery.fieldManagers`; stripped from seed but never auto-deleted from prod.
    ManagerOnly,
}

/// Returns `true` if `obj` matches any configured [`ChildSelector`].
#[must_use]
pub fn matches_child_selector(obj: &StoredObject, selectors: &[ChildSelector]) -> bool {
    selectors.iter().any(|sel| {
        if obj.key.gvr != sel.gvr {
            return false;
        }
        if let Some(ns) = &sel.namespace
            && obj.key.namespace.as_deref() != Some(ns.as_str())
        {
            return false;
        }
        if sel.match_labels.is_empty() {
            return true;
        }
        sel.match_labels
            .iter()
            .all(|(k, v)| obj.label(k) == Some(v.as_str()))
    })
}

/// Matches a Kubernetes `Kind` string against an expected plural resource name.
#[must_use]
pub fn kind_matches_resource(kind: &str, resource: &str) -> bool {
    if kind.is_empty() || resource.is_empty() {
        return false;
    }
    let k = kind.to_ascii_lowercase();
    let r = resource.to_ascii_lowercase();
    if k == r || format!("{k}s") == r {
        return true;
    }
    if (k.ends_with('s') || k.ends_with('x') || k.ends_with("ch") || k.ends_with("sh"))
        && format!("{k}es") == r
    {
        return true;
    }
    if let Some(stem) = k.strip_suffix('y')
        && !matches!(
            stem.as_bytes().last().copied(),
            Some(b'a' | b'e' | b'i' | b'o' | b'u')
        )
        && format!("{stem}ies") == r
    {
        return true;
    }
    false
}

fn is_builtin_subcontroller_edge(
    owner_api_version: &str,
    owner_kind: &str,
    child_gvr: &GvrSelector,
) -> bool {
    let cg = child_gvr.group.as_str();
    let cr = child_gvr.resource.as_str();
    matches!(
        (owner_api_version, owner_kind, cg, cr),
        ("apps/v1", "Deployment", "apps", "replicasets")
            | ("apps/v1", "ReplicaSet", "", "pods")
            | ("apps/v1", "StatefulSet", "", "pods")
            | ("apps/v1", "DaemonSet", "", "pods")
            | ("batch/v1", "Job", "", "pods")
            | ("apps/v1", "StatefulSet", "apps", "controllerrevisions")
            | ("apps/v1", "DaemonSet", "apps", "controllerrevisions")
            | ("batch/v1", "CronJob", "batch", "jobs")
            | ("v1", "Service", "discovery.k8s.io", "endpointslices")
            | ("v1", "Service", "", "endpoints")
    )
}

/// Returns `true` for object identity/status paths that must never be stripped
/// or compared as mutable target-owned non-status co-managed fields.
#[must_use]
pub fn is_protected_identity_path(path: &[FieldPathSegment]) -> bool {
    match path.first().and_then(FieldPathSegment::as_field) {
        Some("apiVersion" | "kind" | "status") => true,
        Some("metadata") => matches!(
            path.get(1).and_then(FieldPathSegment::as_field),
            Some(
                "name"
                    | "namespace"
                    | "uid"
                    | "resourceVersion"
                    | "generation"
                    | "creationTimestamp"
                    | "deletionTimestamp"
                    | "deletionGracePeriodSeconds"
                    | "managedFields"
                    | "ownerReferences"
                    | "selfLink"
            )
        ),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ManagedFieldIdentity<'a> {
    manager: &'a str,
    operation: Option<&'a str>,
    api_version: Option<&'a str>,
    subresource: Option<&'a str>,
}

fn managed_field_identity(entry: &Value) -> Option<ManagedFieldIdentity<'_>> {
    let manager = entry.get("manager").and_then(Value::as_str)?;
    Some(ManagedFieldIdentity {
        manager,
        operation: entry.get("operation").and_then(Value::as_str),
        api_version: entry.get("apiVersion").and_then(Value::as_str),
        subresource: entry.get("subresource").and_then(Value::as_str),
    })
}

/// Learns SSA/REST field manager names written by the shadow operator inside
/// the scratch sandbox by comparing `shadow` against the initial `seed`.
#[must_use]
pub fn learn_shadow_field_managers(
    seed: &SanitizedSeed,
    shadow: &ClusterSnapshot,
) -> BTreeSet<String> {
    let mut learned = BTreeSet::new();
    let is_reserved = |mgr: &str| mgr.is_empty() || mgr == "cupeler" || mgr == "cupeler-replay";

    for (key, shadow_obj) in &shadow.objects {
        if is_noise_gvr(&key.gvr) || is_namespace_gvr(&key.gvr) {
            continue;
        }
        let Some(seed_obj) = seed.objects.get(key) else {
            for mgr in shadow_obj.managers() {
                if !is_reserved(mgr) {
                    learned.insert(mgr.to_string());
                }
            }
            continue;
        };

        let empty: Vec<Value> = Vec::new();
        let seed_entries = seed_obj
            .raw
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        let shadow_entries = shadow_obj
            .raw
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        if shadow_entries.is_empty() {
            continue;
        }

        let mut seed_index: Option<BTreeMap<ManagedFieldIdentity<'_>, Vec<&Value>>> = None;
        for entry in shadow_entries {
            let Some(id) = managed_field_identity(entry) else {
                continue;
            };
            if is_reserved(id.manager) || learned.contains(id.manager) {
                continue;
            }
            let index = seed_index.get_or_insert_with(|| {
                let mut by_id: BTreeMap<ManagedFieldIdentity<'_>, Vec<&Value>> = BTreeMap::new();
                for seed_entry in seed_entries {
                    if let Some(seed_id) = managed_field_identity(seed_entry) {
                        by_id.entry(seed_id).or_default().push(seed_entry);
                    }
                }
                by_id
            });
            let unchanged = index.get(&id).is_some_and(|bucket| bucket.contains(&entry));
            if !unchanged {
                learned.insert(id.manager.to_string());
            }
        }
    }

    learned
}

/// Determines whether `obj` is a target-provisioned child resource, requiring
/// explicit evidence (selector match, `create` permission + confirmed target
/// `managedFields` when known + `controller: true` `ownerReference` not created
/// by a built-in subcontroller like Deployment->ReplicaSet or Service->EndpointSlice).
#[must_use]
pub fn classify_child_ownership(
    obj: &StoredObject,
    root_input_uids: &BTreeSet<String>,
    all_live_uids: &BTreeSet<String>,
    footprint: &DiscoveredFootprint,
    extra_selectors: &[ChildSelector],
) -> ChildOwnership {
    if is_namespace_gvr(&obj.key.gvr) || is_noise_gvr(&obj.key.gvr) {
        return ChildOwnership::None;
    }
    if matches_child_selector(obj, extra_selectors) {
        return ChildOwnership::Strong;
    }
    // Fail closed if malformed ownerReferences exist: do not guess ownership from
    // dangling refs or managedFields when metadata.ownerReferences could not be parsed cleanly.
    if obj.has_malformed_owner_references() {
        return ChildOwnership::None;
    }
    if !footprint.allows_create(&obj.key) {
        return ChildOwnership::None;
    }

    let has_managed_fields = obj.managers().next().is_some();
    if footprint.has_confirmed_managers()
        && has_managed_fields
        && !obj.managers().any(|m| footprint.is_confirmed_manager(m))
    {
        return ChildOwnership::None;
    }

    let owner_refs = obj.owner_references();
    let controller_refs: Vec<_> = owner_refs.iter().filter(|r| r.controller).collect();

    // Unconditionally exclude objects created by built-in Kubernetes subcontrollers
    // (e.g. ReplicaSet -> Pod, Deployment -> ReplicaSet, Service -> EndpointSlice),
    // even if the target operator later patched labels or annotations onto them.
    if controller_refs
        .iter()
        .any(|r| is_builtin_subcontroller_edge(&r.api_version, &r.kind, &obj.key.gvr))
    {
        return ChildOwnership::None;
    }

    if controller_refs
        .iter()
        .any(|r| root_input_uids.contains(&r.uid))
    {
        return ChildOwnership::Strong;
    }

    // If an object is owned by another live object outside our target's root
    // inputs (for example a Pod owning a Service), leave it untouched.
    let owned_by_live_non_input = owner_refs
        .iter()
        .any(|r| all_live_uids.contains(&r.uid) && !root_input_uids.contains(&r.uid));
    if owned_by_live_non_input {
        return ChildOwnership::None;
    }

    // An orphaned child whose input parent was deleted carries a dangling
    // `controller: true` ownerReference whose apiVersion + kind match a watched input GVR.
    let owns_via_deleted_input = controller_refs.iter().any(|r| {
        !all_live_uids.contains(&r.uid)
            && footprint.input_gvrs.iter().any(|g| {
                let scope_ok = footprint
                    .input_scopes
                    .get(g)
                    .is_none_or(|sc| sc.allows_namespace(obj.key.namespace.as_deref()));
                scope_ok
                    && g.api_version() == r.api_version
                    && kind_matches_resource(&r.kind, &g.resource)
            })
    });
    if owns_via_deleted_input {
        return ChildOwnership::Strong;
    }

    // Only explicit fieldManagers may attribute unowned children; never use
    // generic inferred container/deployment names like "manager".
    if !footprint.explicit_field_managers.is_empty()
        && has_managed_fields
        && obj
            .managers()
            .all(|m| footprint.explicit_field_managers.contains(m))
    {
        return ChildOwnership::ManagerOnly;
    }

    ChildOwnership::None
}

/// Walks `path` inside a JSON [`Value`], returning the target reference if present.
#[must_use]
pub fn get_path<'a>(v: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path {
        cur = cur.get(seg.as_str())?;
    }
    Some(cur)
}

/// Walks a `FieldsV1` path supporting object fields and keyed list elements (`k:{...}`).
#[must_use]
pub fn get_managed_path<'a>(v: &'a Value, path: &[FieldPathSegment]) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path {
        match seg {
            FieldPathSegment::Field(name) => {
                cur = cur.get(name.as_str())?;
            }
            FieldPathSegment::ListKey(keys) => {
                let arr = cur.as_array()?;
                cur = arr
                    .iter()
                    .find(|item| FieldPathSegment::matches_list_item(keys, item))?;
            }
        }
    }
    Some(cur)
}

/// Parses a `spec.diff.ignorePaths[].path` entry into [`FieldPathSegment`]s,
/// supporting `k:{...}` associative list selectors as well as field names.
///
/// Returns `None` for empty paths or malformed `k:` selectors so callers fail
/// closed rather than ignoring unintended sibling items.
#[must_use]
pub fn parse_ignore_path(raw_path: &[String]) -> Option<Vec<FieldPathSegment>> {
    if raw_path.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(raw_path.len());
    for seg in raw_path {
        if seg.starts_with("k:") {
            let parsed = FieldPathSegment::parse_fields_v1_key(seg)?;
            if !matches!(parsed, FieldPathSegment::ListKey(_)) {
                return None;
            }
            out.push(parsed);
        } else if let Some(name) = seg.strip_prefix("f:") {
            out.push(FieldPathSegment::Field(name.to_string()));
        } else {
            out.push(FieldPathSegment::Field(seg.clone()));
        }
    }
    Some(out)
}

/// Removes `steps` from `v`, traversing associative lists either across all
/// elements (when a [`FieldPathSegment::Field`] hits a JSON array) or by
/// matching a [`FieldPathSegment::ListKey`] (`k:{...}`) selector.
pub fn remove_ignored_path(v: &mut Value, steps: &[FieldPathSegment]) {
    let Some((first, rest)) = steps.split_first() else {
        return;
    };
    match (v, first) {
        (Value::Object(map), FieldPathSegment::Field(name)) => {
            if rest.is_empty() {
                map.remove(name.as_str());
            } else if let Some(next) = map.get_mut(name.as_str()) {
                remove_ignored_path(next, rest);
            }
        }
        (Value::Array(arr), FieldPathSegment::Field(_)) => {
            for item in arr.iter_mut() {
                remove_ignored_path(item, steps);
            }
        }
        (Value::Array(arr), FieldPathSegment::ListKey(keys)) => {
            if rest.is_empty() {
                arr.retain(|item| !FieldPathSegment::matches_list_item(keys, item));
            } else {
                for item in arr.iter_mut() {
                    if FieldPathSegment::matches_list_item(keys, item) {
                        remove_ignored_path(item, rest);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Matches a `FieldsV1` `path` against a parsed `ignore_steps` rule using the
/// exact same list semantics as [`remove_ignored_path`].
///
/// Returns:
/// - `Some(&[])` when `ignore_steps` covers all of `path` (whole path ignored),
/// - `Some(rem)` when `ignore_steps` ignores a nested subtree inside `path`, or
/// - `None` when `ignore_steps` does not match `path`.
#[must_use]
pub fn match_ignore_path<'a>(
    path: &[FieldPathSegment],
    ignore_steps: &'a [FieldPathSegment],
) -> Option<&'a [FieldPathSegment]> {
    if ignore_steps.is_empty() {
        return Some(&[]);
    }
    if path.is_empty() {
        return Some(ignore_steps);
    }
    match (&path[0], &ignore_steps[0]) {
        (FieldPathSegment::Field(a), FieldPathSegment::Field(b)) if a == b => {
            match_ignore_path(&path[1..], &ignore_steps[1..])
        }
        (FieldPathSegment::ListKey(_), FieldPathSegment::Field(_)) => {
            match_ignore_path(&path[1..], ignore_steps)
        }
        (FieldPathSegment::ListKey(a), FieldPathSegment::ListKey(b))
            if b.iter().all(|(k, val)| a.get(k) == Some(val)) =>
        {
            match_ignore_path(&path[1..], &ignore_steps[1..])
        }
        _ => None,
    }
}

/// Pre-parsed [`IgnorePathRule`](cupeler_types::IgnorePathRule) reused across
/// child canonicalization and co-managed field diffing within a single diff pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedIgnorePathRule {
    /// Optional GVR scope (`None` matches every resource).
    pub gvr: Option<GvrSelector>,
    /// Pre-parsed path steps (`Field` and `ListKey` segments).
    pub steps: Vec<FieldPathSegment>,
}

impl ParsedIgnorePathRule {
    /// Returns `true` if this rule applies to `gvr`.
    #[must_use]
    pub fn applies_to(&self, gvr: &GvrSelector) -> bool {
        self.gvr.as_ref().is_none_or(|g| g == gvr)
    }
}

/// Pre-parses valid [`IgnorePathRule`](cupeler_types::IgnorePathRule) entries once
/// per diff pass, dropping empty paths or malformed `k:` selectors.
#[must_use]
pub fn parse_ignore_rules(rules: &[cupeler_types::IgnorePathRule]) -> Vec<ParsedIgnorePathRule> {
    rules
        .iter()
        .filter_map(|rule| {
            parse_ignore_path(&rule.path).map(|steps| ParsedIgnorePathRule {
                gvr: rule.gvr.clone(),
                steps,
            })
        })
        .collect()
}

fn owned_slice_entries(
    obj: Option<&StoredObject>,
    slice_path: &[String],
    field: &str,
    value: &str,
    extra_volatile_keys: &[String],
) -> Vec<Value> {
    let Some(obj) = obj else {
        return Vec::new();
    };
    let Some(arr) = get_path(&obj.raw, slice_path).and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter(|item| item.get(field).and_then(Value::as_str) == Some(value))
        .map(|item| canonicalize_status(item, extra_volatile_keys))
        .collect()
}

fn canonical_whole_status(obj: Option<&StoredObject>, extra_volatile_keys: &[String]) -> Value {
    let Some(obj) = obj else {
        return Value::Null;
    };
    let Some(status) = obj.raw.get("status") else {
        return Value::Null;
    };
    let canon = canonicalize_status(status, extra_volatile_keys);
    if canon.as_object().is_some_and(serde_json::Map::is_empty) {
        Value::Null
    } else {
        canon
    }
}

/// Unified status-ownership index built once per assay from `spec` and `footprint`.
///
/// Used identically by sanitization (stripping controller-owned status), diffing
/// (comparing owned status views), and remediation planning (scrubbing only the
/// specific rules that diverged).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusOwnership {
    rules_by_gvr: BTreeMap<GvrSelector, Vec<StatusStripRule>>,
}

impl StatusOwnership {
    /// Builds a [`StatusOwnership`] index from explicit `spec.status_strip` rules
    /// plus discovered `/status` output GVRs without a `SharedSliceByField` override.
    #[must_use]
    pub fn new(spec: &CupelSpec, footprint: &DiscoveredFootprint) -> Self {
        let mut rules_by_gvr: BTreeMap<GvrSelector, Vec<StatusStripRule>> = BTreeMap::new();
        for rule in &spec.status_strip {
            rules_by_gvr
                .entry(rule.gvr.clone())
                .or_default()
                .push(rule.clone());
        }
        for gvr in &footprint.status_output_gvrs {
            rules_by_gvr
                .entry(gvr.clone())
                .or_insert_with(|| vec![StatusStripRule::whole_status(gvr.clone())]);
        }
        Self { rules_by_gvr }
    }

    /// Returns all effective [`StatusStripRule`]s for `gvr`.
    #[must_use]
    pub fn rules_for(&self, gvr: &GvrSelector) -> &[StatusStripRule] {
        self.rules_by_gvr.get(gvr).map_or(&[], Vec::as_slice)
    }

    /// Strips controller-owned `.status` fragments from `raw` in place using the
    /// resolved rules for `gvr`.
    pub fn strip_status(&self, raw: &mut Value, gvr: &GvrSelector) {
        for rule in self.rules_for(gvr) {
            apply_status_strip_rule(raw, rule);
        }
    }

    /// Compares controller-owned status between `prod` and `shadow` and returns
    /// the exact subset of [`StatusStripRule`]s whose owned view differed.
    #[must_use]
    pub fn diff_status(
        &self,
        prod: Option<&StoredObject>,
        shadow: Option<&StoredObject>,
        gvr: &GvrSelector,
        extra_volatile_keys: &[String],
    ) -> Vec<StatusStripRule> {
        let mut diverged = Vec::new();
        for rule in self.rules_for(gvr) {
            match rule.kind {
                StatusStripKind::WholeStatus => {
                    if canonical_whole_status(prod, extra_volatile_keys)
                        != canonical_whole_status(shadow, extra_volatile_keys)
                    {
                        diverged.push(rule.clone());
                    }
                }
                StatusStripKind::SharedSliceByField => {
                    let (Some(field), Some(value)) = (&rule.field, &rule.value) else {
                        continue;
                    };
                    let p_entries = owned_slice_entries(
                        prod,
                        &rule.slice_path,
                        field,
                        value,
                        extra_volatile_keys,
                    );
                    let s_entries = owned_slice_entries(
                        shadow,
                        &rule.slice_path,
                        field,
                        value,
                        extra_volatile_keys,
                    );
                    if p_entries != s_entries {
                        diverged.push(rule.clone());
                    }
                }
            }
        }
        diverged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{GvrSelector, ObjectKey};
    use serde_json::json;

    #[test]
    fn learn_shadow_field_managers_indexes_entries_and_get_managed_path_walks_lists() {
        let pod_key = ObjectKey::namespaced(GvrSelector::core("v1", "pods"), "apps", "web-0");
        let seed_obj = StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-0",
                    "namespace": "apps",
                    "managedFields": [
                        {
                            "manager": "kube-controller-manager",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "fieldsV1": {"f:spec": {"f:nodeName": {}}}
                        },
                        {
                            "manager": "partial-op",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:a": {}}}}
                        }
                    ]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "app:v1"},
                        {"name": "sidecar", "image": "sidecar:v2"}
                    ]
                }
            }),
        );
        let shadow_obj = StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-0",
                    "namespace": "apps",
                    "managedFields": [
                        {
                            "manager": "kube-controller-manager",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "fieldsV1": {"f:spec": {"f:nodeName": {}}}
                        },
                        {
                            "manager": "partial-op",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:a": {}, "f:b": {}}}}
                        },
                        {
                            "manager": "manager",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "fieldsV1": {"f:metadata": {"f:annotations": {"f:x": {}}}}
                        }
                    ]
                }
            }),
        );

        let mut seed = SanitizedSeed::default();
        seed.objects.insert(pod_key.clone(), seed_obj.clone());
        let mut shadow = ClusterSnapshot::default();
        shadow.insert(shadow_obj);

        let learned = learn_shadow_field_managers(&seed, &shadow);
        assert_eq!(
            learned,
            BTreeSet::from(["partial-op".to_string(), "manager".to_string()])
        );

        let path = vec![
            FieldPathSegment::field("spec"),
            FieldPathSegment::field("containers"),
            FieldPathSegment::ListKey(BTreeMap::from([(
                "name".into(),
                crate::snapshot::ListKeyScalar::String("sidecar".into()),
            )])),
            FieldPathSegment::field("image"),
        ];
        assert_eq!(
            get_managed_path(&seed_obj.raw, &path),
            Some(&json!("sidecar:v2"))
        );
    }
}
