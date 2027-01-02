//! Snapshot sanitization: isolates clean oracle inputs by stripping
//! controller-provisioned children, controller-owned `.status` (whole or shared
//! slice), and leader-election `Lease`s, while preserving parent `uid` and
//! `generation`, `recoveryEvidence` shells, and `replayExternalStatus` maps.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{
    ChildSelector, CupelSpec, GvrSelector, ObjectKey, StatusStripKind, StatusStripRule,
};
use serde_json::{Map, Value, json};

use crate::canonical::{canonicalize_status, canonicalize_value};
use crate::discovery::DiscoveredFootprint;
use crate::hash::{DeterministicHasher, DeterministicHasherExt};
use crate::ownership::{
    ChildOwnership, StatusOwnership, classify_all_children, get_path,
    is_allowed_root_input_comanaged_path, is_namespace_gvr, is_noise_gvr,
    is_protected_identity_path, is_root_input_object, matches_child_selector,
};
use crate::snapshot::{ClusterSnapshot, FieldPathSegment, ListKeyScalar, StoredObject};

/// Sanitized seed snapshot ready for direct storage pre-seeding (`kine`) and
/// shadow run execution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SanitizedSeed {
    /// Surviving objects with exact `metadata.uid` and `metadata.generation`.
    pub objects: BTreeMap<ObjectKey, StoredObject>,
    /// Controller-provisioned child objects stripped before shadow boot.
    pub stripped_children: BTreeSet<ObjectKey>,
    /// Subset of `stripped_children` classified as [`ChildOwnership::ManagerOnly`]: matched via
    /// explicit `managedFields` attribution, or below an object that is.
    /// Remediation skips deleting these from production to prevent accidental deletion.
    pub manager_only_stripped: BTreeSet<ObjectKey>,
    /// Child keys retained only as metadata shells (MIP-0003 §2.3).
    pub recovery_evidence_keys: BTreeSet<ObjectKey>,
    /// Environment-owned `.status` fragments captured from prod before stripping.
    pub external_status_replay_map: BTreeMap<ObjectKey, Value>,
    /// Configured `SharedSliceByField` identity field names per status-relative
    /// slice path, indexed by [`GvrSelector`] for GVRs present in
    /// `external_status_replay_map` (e.g., `["checks"] -> {"controllerName"}`),
    /// so status replay preserves separate owners and upserts only matching identities.
    pub external_status_slice_keys: BTreeMap<GvrSelector, BTreeMap<Vec<String>, BTreeSet<String>>>,
    /// Non-status JSON field paths owned by the target operator on surviving
    /// co-managed objects (stripped before seeding so clean-start reproduction
    /// can be verified without misclassifying built-in controller objects as children).
    pub comanaged_field_paths: BTreeMap<ObjectKey, BTreeSet<Vec<FieldPathSegment>>>,
}

fn hash_scalar(hasher: &mut DeterministicHasher, val: &ListKeyScalar) {
    match val {
        ListKeyScalar::String(s) => {
            hasher.write_delimited(&[1]);
            hasher.write_str(s);
        }
        ListKeyScalar::Int(n) => {
            hasher.write_delimited(&[2]);
            hasher.write_i64(*n);
        }
        ListKeyScalar::Uint(n) => {
            hasher.write_delimited(&[3]);
            hasher.write_u64(*n);
        }
        ListKeyScalar::Bool(b) => {
            hasher.write_delimited(&[4, u8::from(*b)]);
        }
    }
}

fn hash_key_set(hasher: &mut DeterministicHasher, set: &BTreeSet<ObjectKey>) {
    hasher.write_usize(set.len());
    for key in set {
        hasher.write_object_key(key);
    }
}

impl SanitizedSeed {
    /// Computes a deterministic 128-bit digest of the sanitized oracle inputs,
    /// canonicalizing volatile metadata (`resourceVersion`, `managedFields`, and
    /// condition timestamps) and replay status while also hashing child
    /// classification sets (`stripped_children`, `manager_only_stripped`, and
    /// `recovery_evidence_keys`) so classification shifts invalidate stale runs.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut hasher = DeterministicHasher::new();

        hasher.write_usize(self.objects.len());
        for (key, obj) in &self.objects {
            hasher.write_object_key(key);
            let canon = canonicalize_value(&obj.raw, false);
            hasher.write_json(&canon);
        }

        hasher.write_usize(self.external_status_replay_map.len());
        for (key, status) in &self.external_status_replay_map {
            hasher.write_object_key(key);
            let canon = canonicalize_status(status, &[]);
            hasher.write_json(&canon);
        }

        hasher.write_usize(self.external_status_slice_keys.len());
        for (gvr, slices) in &self.external_status_slice_keys {
            hasher.write_str(&gvr.group);
            hasher.write_str(&gvr.version);
            hasher.write_str(&gvr.resource);
            hasher.write_usize(slices.len());
            for (path, fields) in slices {
                hasher.write_usize(path.len());
                for seg in path {
                    hasher.write_str(seg);
                }
                hasher.write_usize(fields.len());
                for field in fields {
                    hasher.write_str(field);
                }
            }
        }

        hash_key_set(&mut hasher, &self.stripped_children);
        hash_key_set(&mut hasher, &self.manager_only_stripped);
        hash_key_set(&mut hasher, &self.recovery_evidence_keys);

        hasher.write_usize(self.comanaged_field_paths.len());
        for (key, paths) in &self.comanaged_field_paths {
            hasher.write_object_key(key);
            hasher.write_usize(paths.len());
            for path in paths {
                hasher.write_usize(path.len());
                for seg in path {
                    match seg {
                        FieldPathSegment::Field(name) => {
                            hasher.write_delimited(&[1]);
                            hasher.write_str(name);
                        }
                        FieldPathSegment::ListKey(keys) => {
                            hasher.write_delimited(&[2]);
                            hasher.write_usize(keys.len());
                            for (k, val) in keys {
                                hasher.write_str(k);
                                hash_scalar(&mut hasher, val);
                            }
                        }
                        FieldPathSegment::SetValue(val) => {
                            hasher.write_delimited(&[3]);
                            hash_scalar(&mut hasher, val);
                        }
                    }
                }
            }
        }

        hasher.finish_hex()
    }
}

pub(crate) fn collect_input_uid_sets(
    prod: &ClusterSnapshot,
    footprint: &DiscoveredFootprint,
    extra_selectors: &[ChildSelector],
    recovery_evidence: &[ChildSelector],
) -> (BTreeSet<String>, BTreeSet<String>) {
    let all_input_uids = footprint.collect_input_uids(prod);

    let mut root_uids = BTreeSet::new();
    for obj in prod.objects.values() {
        if matches_child_selector(obj, recovery_evidence) {
            continue;
        }
        if is_root_input_object(obj, &all_input_uids, footprint, extra_selectors)
            && let Some(uid) = obj.uid()
        {
            root_uids.insert(uid.to_string());
        }
    }
    (all_input_uids, root_uids)
}

pub(crate) fn collect_all_live_uids(prod: &ClusterSnapshot) -> BTreeSet<String> {
    prod.objects
        .values()
        .filter_map(|obj| obj.uid().map(ToString::to_string))
        .collect()
}

fn build_recovery_evidence_shell(obj: &StoredObject) -> StoredObject {
    let meta = obj
        .raw
        .get("metadata")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut kept_meta = Map::new();
    for field in [
        "name",
        "namespace",
        "uid",
        "generation",
        "creationTimestamp",
        "ownerReferences",
        "labels",
        "annotations",
    ] {
        if let Some(val) = meta.get(field) {
            kept_meta.insert(field.to_string(), val.clone());
        }
    }
    let shell = json!({
        "apiVersion": obj.api_version,
        "kind": obj.kind,
        "metadata": Value::Object(kept_meta),
    });
    StoredObject::new(obj.key.clone(), shell)
}

fn insert_status_path(dest: &mut Map<String, Value>, path: &[String], val: Value) {
    if path.is_empty() {
        return;
    }
    if path.len() == 1 {
        dest.insert(path[0].clone(), val);
        return;
    }
    let entry = dest
        .entry(path[0].clone())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(nested) = entry {
        insert_status_path(nested, &path[1..], val);
    }
}

fn capture_external_status(
    prod: &ClusterSnapshot,
    spec: &CupelSpec,
    status_ownership: &StatusOwnership,
    footprint: &DiscoveredFootprint,
) -> BTreeMap<ObjectKey, Value> {
    let mut replay = BTreeMap::new();
    if !spec.replay_external_status.enabled {
        return replay;
    }
    for (key, obj) in &prod.objects {
        let Some(raw_status) = obj.raw.get("status") else {
            continue;
        };
        let matching_rules: Vec<_> = spec
            .replay_external_status
            .rules
            .iter()
            .filter(|rule| rule.gvr == key.gvr)
            .collect();
        if matching_rules.is_empty() {
            continue;
        }
        // Exclude any controller-owned status (including RBAC-discovered whole-status
        // or shared-slice rules) so replay never feeds the target's own production
        // status back into the scratch sandbox as external input.
        let mut status_holder = json!({ "status": raw_status.clone() });
        if footprint.allows_status_output(key) {
            status_ownership.strip_status(&mut status_holder, &key.gvr);
            prune_empty_status(&mut status_holder);
        }
        let Some(status) = status_holder.get("status") else {
            continue;
        };
        let mut captured = Map::new();
        for rule in matching_rules {
            if rule.status_paths.is_empty() {
                if let Some(m) = status.as_object() {
                    for (k, v) in m {
                        captured.insert(k.clone(), v.clone());
                    }
                }
            } else {
                for path in &rule.status_paths {
                    if let Some(fragment) = get_path(status, path) {
                        insert_status_path(&mut captured, path, fragment.clone());
                    }
                }
            }
        }
        if !captured.is_empty() {
            replay.insert(key.clone(), Value::Object(captured));
        }
    }
    replay
}

/// Strips a [`StatusStripRule`] from a raw Kubernetes object in place.
pub fn apply_status_strip_rule(raw: &mut Value, rule: &StatusStripRule) -> bool {
    match rule.kind {
        StatusStripKind::WholeStatus => raw
            .as_object_mut()
            .is_some_and(|m| m.remove("status").is_some()),
        StatusStripKind::SharedSliceByField => {
            let (Some(field), Some(value)) = (&rule.field, &rule.value) else {
                return false;
            };
            if rule.slice_path.is_empty() {
                return false;
            }
            let Some(last) = rule.slice_path.last() else {
                return false;
            };
            let mut cursor = &mut *raw;
            for seg in &rule.slice_path[..rule.slice_path.len() - 1] {
                let Some(next) = cursor.get_mut(seg.as_str()) else {
                    return false;
                };
                cursor = next;
            }
            let Some(parent_obj) = cursor.as_object_mut() else {
                return false;
            };
            let Some(arr) = parent_obj.get_mut(last).and_then(Value::as_array_mut) else {
                return false;
            };
            let before = arr.len();
            arr.retain(|item| item.get(field.as_str()).and_then(Value::as_str) != Some(value));
            let changed = arr.len() != before;
            if arr.is_empty() {
                parent_obj.remove(last);
            }
            if changed {
                prune_empty_status(raw);
            }
            changed
        }
    }
}

fn prune_empty_status(raw: &mut Value) {
    if raw
        .get("status")
        .and_then(Value::as_object)
        .is_some_and(Map::is_empty)
        && let Some(m) = raw.as_object_mut()
    {
        m.remove("status");
    }
}

fn has_path_with_prefix(
    set: &BTreeSet<Vec<FieldPathSegment>>,
    prefix: &[FieldPathSegment],
) -> bool {
    use std::ops::Bound;

    set.range::<[FieldPathSegment], _>((Bound::Included(prefix), Bound::Unbounded))
        .next()
        .is_some_and(|candidate| candidate.starts_with(prefix))
}

fn is_list_identity_leaf(path: &[FieldPathSegment]) -> bool {
    let Some((FieldPathSegment::Field(leaf), prefix)) = path.split_last() else {
        return false;
    };
    matches!(
        prefix.last(),
        Some(FieldPathSegment::ListKey(keys)) if keys.contains_key(leaf.as_str())
    )
}

fn remove_owned_field_path(
    raw: &mut Value,
    path: &[FieldPathSegment],
    allow_prune_key_only_item: bool,
) {
    fn inner(v: &mut Value, path: &[FieldPathSegment], allow_prune_key_only_item: bool) {
        let Some((first, rest)) = path.split_first() else {
            return;
        };
        match first {
            FieldPathSegment::Field(name) => {
                let Some(map) = v.as_object_mut() else {
                    return;
                };
                if rest.is_empty() {
                    map.remove(name.as_str());
                } else if let Some(next) = map.get_mut(name.as_str()) {
                    inner(next, rest, allow_prune_key_only_item);
                }
            }
            FieldPathSegment::ListKey(keys) => {
                let Some(arr) = v.as_array_mut() else {
                    return;
                };
                if rest.is_empty() {
                    arr.retain(|item| !FieldPathSegment::matches_list_item(keys, item));
                    return;
                }
                if rest.len() == 1
                    && let Some(leaf) = rest[0].as_field()
                    && keys.contains_key(leaf)
                {
                    if allow_prune_key_only_item {
                        arr.retain(|item| {
                            !(FieldPathSegment::matches_list_item(keys, item)
                                && item
                                    .as_object()
                                    .is_some_and(|m| m.keys().all(|k| keys.contains_key(k))))
                        });
                    }
                    return;
                }
                if let Some(item) = arr
                    .iter_mut()
                    .find(|item| FieldPathSegment::matches_list_item(keys, item))
                {
                    inner(item, rest, allow_prune_key_only_item);
                }
                arr.retain(|item| !item.as_object().is_some_and(Map::is_empty));
            }
            FieldPathSegment::SetValue(scalar) => {
                let Some(arr) = v.as_array_mut() else {
                    return;
                };
                if rest.is_empty() {
                    arr.retain(|item| !scalar.matches_json(item));
                }
            }
        }
    }

    inner(raw, path, allow_prune_key_only_item);
    if let Some(meta) = raw.get_mut("metadata").and_then(Value::as_object_mut) {
        for field in ["labels", "annotations"] {
            if meta
                .get(field)
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty)
            {
                meta.remove(field);
            }
        }
        if meta
            .get("finalizers")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            meta.remove("finalizers");
        }
    }
}

fn managed_fields_entry_touches_only_allowed_root_metadata(entry: &Value) -> bool {
    let Some(v1) = entry.get("fieldsV1").and_then(Value::as_object) else {
        return false;
    };
    for (k, val) in v1 {
        if k == "." {
            continue;
        }
        if k != "f:metadata" {
            return false;
        }
        let Some(meta_map) = val.as_object() else {
            return false;
        };
        if meta_map.keys().any(|mk| {
            mk != "." && !matches!(mk.as_str(), "f:labels" | "f:annotations" | "f:finalizers")
        }) {
            return false;
        }
    }
    true
}

fn prune_managed_fields_for_target(
    raw: &mut Value,
    footprint: &DiscoveredFootprint,
    is_root_input: bool,
) {
    let Some(meta) = raw.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(arr) = meta.get_mut("managedFields").and_then(Value::as_array_mut) else {
        return;
    };
    arr.retain(|entry| {
        if entry.get("subresource").and_then(Value::as_str) == Some("status") {
            return true;
        }
        let Some(mgr) = entry.get("manager").and_then(Value::as_str) else {
            return true;
        };
        if !footprint.matches_unambiguous_comanaged_manager(mgr) {
            return true;
        }
        if is_root_input && !managed_fields_entry_touches_only_allowed_root_metadata(entry) {
            return true;
        }
        false
    });
    if arr.is_empty() {
        meta.remove("managedFields");
    }
}

fn prune_status_managed_fields(raw: &mut Value) {
    let Some(meta) = raw.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(arr) = meta.get_mut("managedFields").and_then(Value::as_array_mut) else {
        return;
    };
    arr.retain(|entry| entry.get("subresource").and_then(Value::as_str) != Some("status"));
    if arr.is_empty() {
        meta.remove("managedFields");
    }
}

/// Sanitizes a production snapshot into clean oracle inputs.
#[must_use]
pub fn sanitize_snapshot(
    prod: &ClusterSnapshot,
    footprint: &DiscoveredFootprint,
    spec: &CupelSpec,
) -> SanitizedSeed {
    let status_ownership = StatusOwnership::new(spec, footprint);
    let external_status_replay_map =
        capture_external_status(prod, spec, &status_ownership, footprint);
    let replay_gvrs: BTreeSet<&GvrSelector> =
        external_status_replay_map.keys().map(|k| &k.gvr).collect();
    let mut external_status_slice_keys: BTreeMap<
        GvrSelector,
        BTreeMap<Vec<String>, BTreeSet<String>>,
    > = BTreeMap::new();
    for rule in &spec.status_strip {
        if rule.kind == StatusStripKind::SharedSliceByField
            && replay_gvrs.contains(&rule.gvr)
            && rule.slice_path.first().map(String::as_str) == Some("status")
            && rule.slice_path.len() >= 2
            && let Some(field) = rule.field.as_deref().filter(|f| !f.trim().is_empty())
        {
            external_status_slice_keys
                .entry(rule.gvr.clone())
                .or_default()
                .entry(rule.slice_path[1..].to_vec())
                .or_default()
                .insert(field.to_string());
        }
    }
    let (all_input_uids, root_input_uids) = collect_input_uid_sets(
        prod,
        footprint,
        &spec.discovery.extra_child_selectors,
        &spec.discovery.recovery_evidence,
    );
    let all_live_uids = collect_all_live_uids(prod);
    let child_classifications = classify_all_children(
        prod,
        &root_input_uids,
        &all_live_uids,
        footprint,
        &spec.discovery.extra_child_selectors,
        &spec.discovery.recovery_evidence,
    );

    let mut seed = SanitizedSeed {
        external_status_replay_map,
        external_status_slice_keys,
        ..SanitizedSeed::default()
    };

    for (key, obj) in &prod.objects {
        if is_noise_gvr(&key.gvr) {
            continue;
        }

        let is_ns = is_namespace_gvr(&key.gvr);
        let is_recovery = !is_ns && matches_child_selector(obj, &spec.discovery.recovery_evidence);
        let is_extra_child =
            !is_ns && matches_child_selector(obj, &spec.discovery.extra_child_selectors);
        if !is_ns && !is_recovery && !is_extra_child && !footprint.allows_any(key) {
            continue;
        }

        if is_recovery {
            seed.recovery_evidence_keys.insert(key.clone());
            seed.objects
                .insert(key.clone(), build_recovery_evidence_shell(obj));
            continue;
        }

        match child_classifications
            .get(key)
            .copied()
            .unwrap_or(ChildOwnership::None)
        {
            ChildOwnership::Strong => {
                seed.stripped_children.insert(key.clone());
                continue;
            }
            ChildOwnership::ManagerOnly => {
                seed.stripped_children.insert(key.clone());
                seed.manager_only_stripped.insert(key.clone());
                continue;
            }
            ChildOwnership::None => {}
        }

        let is_root_input = is_root_input_object(
            obj,
            &all_input_uids,
            footprint,
            &spec.discovery.extra_child_selectors,
        );
        let mut clean = obj.clone();
        if footprint.allows_output(key)
            && (footprint.has_confirmed_managers() || !footprint.target_managers.is_empty())
        {
            let mut target_paths = BTreeSet::new();
            let mut other_paths = BTreeSet::new();
            for (mgr, path) in obj.managed_non_status_field_paths() {
                if is_protected_identity_path(&path) {
                    continue;
                }
                if footprint.matches_unambiguous_comanaged_manager(&mgr)
                    && (!is_root_input || is_allowed_root_input_comanaged_path(&path))
                {
                    target_paths.insert(path);
                } else {
                    other_paths.insert(path);
                }
            }
            let (mut regular_paths, mut identity_paths): (Vec<_>, Vec<_>) = target_paths
                .into_iter()
                .filter(|path| !has_path_with_prefix(&other_paths, path))
                .partition(|path| !is_list_identity_leaf(path));
            regular_paths.append(&mut identity_paths);

            let mut stripped_any = false;
            for path in regular_paths {
                let allow_prune_key_only_item = if is_list_identity_leaf(&path) {
                    let item_prefix = &path[..path.len() - 1];
                    !has_path_with_prefix(&other_paths, item_prefix)
                } else {
                    false
                };
                remove_owned_field_path(&mut clean.raw, &path, allow_prune_key_only_item);
                seed.comanaged_field_paths
                    .entry(key.clone())
                    .or_default()
                    .insert(path);
                stripped_any = true;
            }
            if stripped_any {
                prune_managed_fields_for_target(&mut clean.raw, footprint, is_root_input);
            }
        }
        if footprint.allows_status_output(key) {
            status_ownership.strip_status(&mut clean.raw, &key.gvr);
            prune_empty_status(&mut clean.raw);
            if clean.raw.get("status").is_none() {
                prune_status_managed_fields(&mut clean.raw);
            }
        }
        seed.objects.insert(key.clone(), clean);
    }

    seed
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{
        ChildSelector, DiffPolicy, DiscoveryPolicy, ExternalStatusRule, GvrSelector,
        ReplayExternalStatusPolicy, TargetRef,
    };

    fn test_spec() -> CupelSpec {
        CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "minkgw-controller".into(),
                namespace: None,
            },
            mode: cupeler_types::AssayMode::Audit,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: DiscoveryPolicy {
                recovery_evidence: vec![ChildSelector {
                    gvr: GvrSelector::new("apps", "v1", "deployments"),
                    match_labels: BTreeMap::from([("recovery".into(), "true".into())]),
                    namespace: None,
                }],
                extra_child_selectors: vec![ChildSelector {
                    gvr: GvrSelector::core("v1", "secrets"),
                    match_labels: BTreeMap::from([("owned-by".into(), "op".into())]),
                    namespace: None,
                }],
                ..DiscoveryPolicy::default()
            },
            status_strip: vec![StatusStripRule::shared_slice_by_field(
                GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
                vec!["status".into(), "parents".into()],
                "controllerName",
                "minkgw.io/gw",
            )],
            replay_external_status: ReplayExternalStatusPolicy {
                enabled: true,
                rules: vec![ExternalStatusRule {
                    gvr: GvrSelector::core("v1", "services"),
                    status_paths: vec![vec!["loadBalancer".into()]],
                }],
            },
            pod_overrides: Default::default(),
            sandbox: Default::default(),
            diff: DiffPolicy::default(),
            remediation: Default::default(),
        }
    }

    #[test]
    fn sanitize_preserves_uid_generation_shared_slices_and_replay_status() {
        let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let svc_gvr = GvrSelector::core("v1", "services");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let secret_gvr = GvrSelector::core("v1", "secrets");
        let lease_gvr = GvrSelector::new("coordination.k8s.io", "v1", "leases");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            ObjectKey::namespaced(gw_gvr.clone(), "infra", "gw"),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-99", "generation": 7},
                "spec": {"gatewayClassName": "minkgw"},
                "status": {"conditions": [{"type": "Accepted", "status": "True"}]}
            }),
        ));
        prod.insert(StoredObject::new(
            ObjectKey::namespaced(route_gvr.clone(), "apps", "r"),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 3},
                "spec": {"parentRefs": [{"name": "gw"}]},
                "status": {
                    "parents": [
                        {"controllerName": "minkgw.io/gw", "parentRef": {"name": "gw"}},
                        {"controllerName": "other.io/gw", "parentRef": {"name": "other"}}
                    ]
                }
            }),
        ));
        let svc_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "gw-svc");
        prod.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "gw-svc",
                    "namespace": "infra",
                    "uid": "svc-uid-1",
                    "ownerReferences": [{"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "name": "gw", "uid": "gw-uid-99", "controller": true}]
                },
                "spec": {"type": "LoadBalancer"},
                "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}}
            }),
        ));
        let dep_key = ObjectKey::namespaced(dep_gvr.clone(), "infra", "gw-dp");
        prod.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "gw-dp",
                    "namespace": "infra",
                    "uid": "dp-uid-1",
                    "labels": {"recovery": "true"},
                    "ownerReferences": [{"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "name": "gw", "uid": "gw-uid-99"}]
                },
                "spec": {"replicas": 2},
                "status": {"readyReplicas": 2}
            }),
        ));
        let sec_key = ObjectKey::namespaced(secret_gvr, "other-ns", "ca");
        prod.insert(StoredObject::new(
            sec_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "ca", "namespace": "other-ns", "labels": {"owned-by": "op"}},
                "data": {"tls.crt": "AA=="}
            }),
        ));
        let lease_key = ObjectKey::namespaced(lease_gvr, "minkgw-system", "minkgw-controller-lock");
        prod.insert(StoredObject::new(
            lease_key.clone(),
            json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "minkgw-controller-lock", "namespace": "minkgw-system"}
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([gw_gvr.clone(), route_gvr.clone()]),
            output_gvrs: BTreeSet::from([svc_gvr, dep_gvr]),
            status_output_gvrs: BTreeSet::from([gw_gvr.clone(), route_gvr.clone()]),
            explicit_field_managers: BTreeSet::new(),
            target_managers: BTreeSet::from(["minkgw-controller".into()]),
            ..DiscoveredFootprint::default()
        };

        let seed = sanitize_snapshot(&prod, &footprint, &test_spec());
        // Child Service and extra-selector Secret are stripped; noise Lease is dropped without entering stripped_children.
        assert!(seed.stripped_children.contains(&svc_key));
        assert!(seed.stripped_children.contains(&sec_key));
        assert!(!seed.stripped_children.contains(&lease_key));
        assert!(!seed.objects.contains_key(&lease_key));
        assert!(!seed.objects.contains_key(&svc_key));

        // External LB status of stripped Service was captured for replay!
        assert_eq!(
            seed.external_status_replay_map.get(&svc_key),
            Some(&json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}}))
        );

        // Recovery evidence shell keeps uid/ownerReferences but drops spec/status.
        assert!(seed.recovery_evidence_keys.contains(&dep_key));
        let shell = &seed.objects[&dep_key];
        assert_eq!(shell.uid(), Some("dp-uid-1"));
        assert!(shell.raw.get("spec").is_none());
        assert!(shell.raw.get("status").is_none());

        // Gateway keeps uid and generation, whole status stripped.
        let gw = &seed.objects[&ObjectKey::namespaced(gw_gvr, "infra", "gw")];
        assert_eq!(gw.uid(), Some("gw-uid-99"));
        assert_eq!(gw.generation(), Some(7));
        assert!(gw.raw.get("status").is_none());

        // TCPRoute keeps sibling controller's status.parents entry and drops ours.
        let route = &seed.objects[&ObjectKey::namespaced(route_gvr, "apps", "r")];
        assert_eq!(
            route.raw.pointer("/status/parents"),
            Some(&json!([{"controllerName": "other.io/gw", "parentRef": {"name": "other"}}]))
        );
    }

    #[test]
    fn unrelated_pod_owned_service_survives_sanitization_with_v1_configmap_input() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let pod_gvr = GvrSelector::core("v1", "pods");
        let svc_gvr = GvrSelector::core("v1", "services");

        let cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "app-config");
        let pod_key = ObjectKey::namespaced(pod_gvr, "apps", "web-0");
        let pod_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "unrelated-pod-svc");
        let dangling_pod_svc_key =
            ObjectKey::namespaced(svc_gvr.clone(), "apps", "dangling-pod-svc");
        let target_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "cm-derived-svc");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            cm_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "app-config", "namespace": "apps", "uid": "cm-uid-1"}
            }),
        ));
        prod.insert(StoredObject::new(
            pod_key,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web-0", "namespace": "apps", "uid": "pod-uid-1"}
            }),
        ));
        prod.insert(StoredObject::new(
            pod_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "unrelated-pod-svc",
                    "namespace": "apps",
                    "uid": "svc-pod-1",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": "web-0",
                        "uid": "pod-uid-1",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        prod.insert(StoredObject::new(
            dangling_pod_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "dangling-pod-svc",
                    "namespace": "apps",
                    "uid": "svc-pod-2",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": "gone-pod",
                        "uid": "pod-uid-deleted",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        prod.insert(StoredObject::new(
            target_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "cm-derived-svc",
                    "namespace": "apps",
                    "uid": "svc-cm-1",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "app-config",
                        "uid": "cm-uid-1",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([cm_gvr]),
            output_gvrs: BTreeSet::from([svc_gvr]),
            status_output_gvrs: BTreeSet::new(),
            explicit_field_managers: BTreeSet::from(["configmap-sync".into()]),
            target_managers: BTreeSet::from(["configmap-sync".into()]),
            ..DiscoveredFootprint::default()
        };

        let seed = sanitize_snapshot(&prod, &footprint, &test_spec());
        assert!(seed.stripped_children.contains(&target_svc_key));
        assert!(!seed.stripped_children.contains(&pod_svc_key));
        assert!(!seed.stripped_children.contains(&dangling_pod_svc_key));
        assert!(seed.objects.contains_key(&cm_key));
        assert!(seed.objects.contains_key(&pod_svc_key));
        assert!(seed.objects.contains_key(&dangling_pod_svc_key));
        assert!(!seed.objects.contains_key(&target_svc_key));
    }

    #[test]
    fn foreign_manager_configmap_namespace_and_malformed_owner_refs_survive_sanitization() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let ns_gvr = GvrSelector::core("v1", "namespaces");

        let foreign_cm = ObjectKey::namespaced(cm_gvr.clone(), "kube-public", "foreign-cm");
        let explicit_cm = ObjectKey::namespaced(cm_gvr.clone(), "apps", "my-op-cm");
        let malformed_cm = ObjectKey::namespaced(cm_gvr.clone(), "apps", "malformed-owner-cm");
        let ns_key = ObjectKey::cluster(ns_gvr.clone(), "apps");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            ns_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": "apps",
                    "uid": "ns-uid-1",
                    "managedFields": [{"manager": "explicit-op"}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            foreign_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "foreign-cm",
                    "namespace": "kube-public",
                    "uid": "cm-foreign-1",
                    "managedFields": [{"manager": "manager"}]
                },
                "data": {"k": "v"}
            }),
        ));
        prod.insert(StoredObject::new(
            explicit_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "my-op-cm",
                    "namespace": "apps",
                    "uid": "cm-explicit-1",
                    "managedFields": [{"manager": "explicit-op"}]
                },
                "data": {"k": "v"}
            }),
        ));
        prod.insert(StoredObject::new(
            malformed_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "malformed-owner-cm",
                    "namespace": "apps",
                    "uid": "cm-bad-1",
                    "ownerReferences": [{"kind": "Broken"}],
                    "managedFields": [{"manager": "explicit-op"}]
                }
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::new(),
            output_gvrs: BTreeSet::from([cm_gvr, ns_gvr]),
            status_output_gvrs: BTreeSet::new(),
            explicit_field_managers: BTreeSet::from(["explicit-op".into()]),
            target_managers: BTreeSet::from(["explicit-op".into(), "op-deploy".into()]),
            ..DiscoveredFootprint::default()
        };

        let seed = sanitize_snapshot(&prod, &footprint, &test_spec());
        assert!(seed.objects.contains_key(&foreign_cm));
        assert!(!seed.stripped_children.contains(&foreign_cm));

        assert!(seed.objects.contains_key(&ns_key));
        assert!(!seed.stripped_children.contains(&ns_key));

        assert!(seed.objects.contains_key(&malformed_cm));
        assert!(!seed.stripped_children.contains(&malformed_cm));

        assert!(!seed.objects.contains_key(&explicit_cm));
        assert!(seed.stripped_children.contains(&explicit_cm));
        assert!(seed.manager_only_stripped.contains(&explicit_cm));
    }

    #[test]
    fn builtin_controller_hierarchy_and_namespace_scoped_secrets_are_isolated() {
        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");
        let pod_gvr = GvrSelector::core("v1", "pods");
        let svc_gvr = GvrSelector::core("v1", "services");
        let es_gvr = GvrSelector::new("discovery.k8s.io", "v1", "endpointslices");
        let sec_gvr = GvrSelector::core("v1", "secrets");

        let myapp_key = ObjectKey::namespaced(myapp_gvr.clone(), "apps-system", "web");
        let dep_key = ObjectKey::namespaced(dep_gvr.clone(), "apps-system", "web-dep");
        let rs_key = ObjectKey::namespaced(rs_gvr.clone(), "apps-system", "web-dep-rs");
        let pod_key = ObjectKey::namespaced(pod_gvr.clone(), "apps-system", "web-dep-pod");
        let svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps-system", "web-svc");
        let es_key = ObjectKey::namespaced(es_gvr.clone(), "apps-system", "web-svc-es");
        let allowed_sec = ObjectKey::namespaced(sec_gvr.clone(), "apps-system", "app-secret");
        let forbidden_sec = ObjectKey::namespaced(sec_gvr, "kube-system", "cluster-secret");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            myapp_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "web",
                    "namespace": "apps-system",
                    "uid": "myapp-1",
                    "resourceVersion": "10",
                    "managedFields": [{"manager": "myapp-op"}]
                },
                "status": {"phase": "Ready"}
            }),
        ));
        prod.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps-system",
                    "uid": "dep-1",
                    "ownerReferences": [{
                        "apiVersion": "example.io/v1",
                        "kind": "MyApp",
                        "name": "web",
                        "uid": "myapp-1",
                        "controller": true
                    }],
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
                    "namespace": "apps-system",
                    "uid": "rs-1",
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "web-dep",
                        "uid": "dep-1",
                        "controller": true
                    }],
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
                    "namespace": "apps-system",
                    "uid": "pod-1",
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "ReplicaSet",
                        "name": "web-dep-rs",
                        "uid": "rs-1",
                        "controller": true
                    }],
                    "managedFields": [{"manager": "kube-controller-manager"}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "web-svc", "namespace": "apps-system", "uid": "svc-1"}
            }),
        ));
        prod.insert(StoredObject::new(
            es_key.clone(),
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "web-svc-es",
                    "namespace": "apps-system",
                    "uid": "es-1",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Service",
                        "name": "web-svc",
                        "uid": "svc-1",
                        "controller": true
                    }],
                    "managedFields": [{"manager": "endpointslice-controller"}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            allowed_sec.clone(),
            json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "app-secret", "namespace": "apps-system"}, "data": {"k": "dmFs"}}),
        ));
        prod.insert(StoredObject::new(
            forbidden_sec.clone(),
            json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "cluster-secret", "namespace": "kube-system"}, "data": {"k": "c2Vj"}}),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "myapp-op".into(),
            namespace: "apps-system".into(),
            service_account: "myapp-sa".into(),
            container_name: "manager".into(),
            image: "myapp:v1".into(),
            served_versions: BTreeMap::from([(
                ("example.io".into(), "myapps".into()),
                "v1".into(),
            )]),
            rbac_rules: vec![
                crate::discovery::RbacRule {
                    api_groups: vec!["example.io".into()],
                    resources: vec!["myapps".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    namespace: Some("apps-system".into()),
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["example.io".into()],
                    resources: vec!["myapps/status".into()],
                    verbs: vec!["patch".into()],
                    namespace: Some("apps-system".into()),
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
                    namespace: Some("apps-system".into()),
                    ..Default::default()
                },
                // Even with full RBAC on replicasets/pods/endpointslices, built-in children are not claimed.
                crate::discovery::RbacRule {
                    api_groups: vec!["apps".into()],
                    resources: vec!["replicasets".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "delete".into(),
                    ],
                    namespace: Some("apps-system".into()),
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["pods".into(), "services".into(), "secrets".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "delete".into(),
                    ],
                    namespace: Some("apps-system".into()),
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["discovery.k8s.io".into()],
                    resources: vec!["endpointslices".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "delete".into(),
                    ],
                    namespace: Some("apps-system".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut spec = test_spec();
        spec.discovery = DiscoveryPolicy::default();
        let fp = crate::discovery::discover_footprint(&target, &spec);
        let seed = sanitize_snapshot(&prod, &fp, &spec);

        // Operator's direct Deployment child is stripped, while ReplicaSet, Pod, Service input, EndpointSlice, and in-scope Secret survive.
        assert!(seed.stripped_children.contains(&dep_key));
        assert!(!seed.stripped_children.contains(&rs_key));
        assert!(!seed.stripped_children.contains(&pod_key));
        assert!(!seed.stripped_children.contains(&es_key));
        assert!(seed.objects.contains_key(&myapp_key));
        assert!(seed.objects.contains_key(&rs_key));
        assert!(seed.objects.contains_key(&pod_key));
        assert!(seed.objects.contains_key(&svc_key));
        assert!(seed.objects.contains_key(&es_key));
        assert!(seed.objects.contains_key(&allowed_sec));
        assert!(!seed.objects.contains_key(&forbidden_sec));

        // Unrelated MyApp status / resourceVersion mutation does NOT alter SanitizedSeed::digest().
        let digest_before = seed.digest();
        let mut prod_mutated_status = prod;
        prod_mutated_status.insert(StoredObject::new(
            myapp_key,
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "web",
                    "namespace": "apps-system",
                    "uid": "myapp-1",
                    "resourceVersion": "999",
                    "managedFields": [{"manager": "myapp-op"}]
                },
                "status": {"phase": "Updating"}
            }),
        ));
        let seed_after = sanitize_snapshot(&prod_mutated_status, &fp, &spec);
        assert_eq!(seed_after.digest(), digest_before);
    }

    #[test]
    fn kubebuilder_default_manager_is_learned_from_shadow_and_comanaged_pod_preserves_pod() {
        use crate::ownership::learn_shadow_field_managers;

        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");
        let pod_gvr = GvrSelector::core("v1", "pods");
        let cm_gvr = GvrSelector::core("v1", "configmaps");

        let myapp_key = ObjectKey::namespaced(myapp_gvr.clone(), "apps-system", "web");
        let dep_key = ObjectKey::namespaced(dep_gvr.clone(), "apps-system", "web-dep");
        let stale_cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps-system", "web-stale-cm");
        let orphan_cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps-system", "gone-orphan-cm");
        let rs_key = ObjectKey::namespaced(rs_gvr.clone(), "apps-system", "web-dep-rs");
        let pod_key = ObjectKey::namespaced(pod_gvr.clone(), "apps-system", "web-dep-pod");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            myapp_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "web",
                    "namespace": "apps-system",
                    "uid": "myapp-1",
                    "managedFields": [{"manager": "manager", "subresource": "status", "fieldsV1": {"f:phase": {}}}]
                },
                "status": {"phase": "Ready"}
            }),
        ));
        prod.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps-system",
                    "uid": "dep-1",
                    "ownerReferences": [{
                        "apiVersion": "example.io/v1",
                        "kind": "MyApp",
                        "name": "web",
                        "uid": "myapp-1",
                        "controller": true
                    }],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"replicas": 1}
            }),
        ));
        prod.insert(StoredObject::new(
            stale_cm_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "web-stale-cm",
                    "namespace": "apps-system",
                    "uid": "cm-1",
                    "ownerReferences": [{
                        "apiVersion": "example.io/v1",
                        "kind": "MyApp",
                        "name": "web",
                        "uid": "myapp-1",
                        "controller": true
                    }],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {}}}]
                },
                "data": {"old": "1"}
            }),
        ));
        prod.insert(StoredObject::new(
            orphan_cm_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "gone-orphan-cm",
                    "namespace": "apps-system",
                    "uid": "cm-2",
                    "ownerReferences": [{
                        "apiVersion": "example.io/v1",
                        "kind": "MyApp",
                        "name": "gone",
                        "uid": "deleted-myapp-uid",
                        "controller": true
                    }],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {}}}]
                },
                "data": {"orphan": "1"}
            }),
        ));
        prod.insert(StoredObject::new(
            rs_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "web-dep-rs",
                    "namespace": "apps-system",
                    "uid": "rs-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web-dep", "uid": "dep-1", "controller": true}],
                    "managedFields": [{"manager": "kube-controller-manager", "fieldsV1": {"f:spec": {}}}]
                }
            }),
        ));
        // ReplicaSet-owned Pod whose labels were patched by target manager `"manager"`.
        prod.insert(StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-dep-pod",
                    "namespace": "apps-system",
                    "uid": "pod-1",
                    "labels": {"pod-template-hash": "abc", "app.kubernetes.io/role": "worker"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-dep-rs", "uid": "rs-1", "controller": true}],
                    "managedFields": [
                        {"manager": "kube-controller-manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:pod-template-hash": {}}}}},
                        {"manager": "manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:app.kubernetes.io/role": {}}}}}
                    ]
                }
            }),
        ));

        let target = crate::discovery::ControllerTargetInfo {
            deployment_name: "myapp-controller-manager".into(),
            namespace: "apps-system".into(),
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
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                crate::discovery::RbacRule {
                    api_groups: vec!["example.io".into()],
                    resources: vec!["myapps/status".into()],
                    verbs: vec!["patch".into()],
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
                    resources: vec!["pods".into(), "configmaps".into()],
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

        let mut spec = test_spec();
        spec.discovery = DiscoveryPolicy::default();
        let mut fp = crate::discovery::discover_footprint(&target, &spec);
        // Initially unconfirmed ("manager" excluded from guessed target_managers): all 3 children stripped!
        let seed_initial = sanitize_snapshot(&prod, &fp, &spec);
        assert!(seed_initial.stripped_children.contains(&dep_key));
        assert!(seed_initial.stripped_children.contains(&stale_cm_key));
        assert!(seed_initial.stripped_children.contains(&orphan_cm_key));
        // ReplicaSet Pod is NEVER treated as a stripped child despite having target/patch RBAC.
        assert!(!seed_initial.stripped_children.contains(&pod_key));
        assert!(seed_initial.objects.contains_key(&pod_key));

        // Simulate shadow recreations using default kubebuilder manager name `"manager"`.
        let mut shadow = ClusterSnapshot {
            objects: seed_initial.objects.clone(),
        };
        shadow.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps-system",
                    "uid": "shadow-dep-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"replicas": 1}
            }),
        ));
        let learned = learn_shadow_field_managers(&seed_initial, &shadow, &fp);
        assert!(learned.contains("manager"));
        fp.add_confirmed_managers(learned);

        // With learned generic `"manager"`, owned children (`dep`, `stale-cm`, `orphan-cm`)
        // are stripped, while ReplicaSet Pod survives intact WITHOUT blindly stripping `"manager"`
        // paths across the cluster before shadow execution.
        let seed_confirmed = sanitize_snapshot(&prod, &fp, &spec);
        assert!(seed_confirmed.stripped_children.contains(&dep_key));
        assert!(seed_confirmed.stripped_children.contains(&stale_cm_key));
        assert!(seed_confirmed.stripped_children.contains(&orphan_cm_key));
        assert!(!seed_confirmed.stripped_children.contains(&pod_key));
        let clean_pod = &seed_confirmed.objects[&pod_key];
        assert_eq!(clean_pod.label("pod-template-hash"), Some("abc"));
        assert_eq!(clean_pod.label("app.kubernetes.io/role"), Some("worker"));
        assert!(!seed_confirmed.comanaged_field_paths.contains_key(&pod_key));

        // Explicit `spec.discovery.fieldManagers` opt-in strips the Pod label pre-seed while
        // still protecting `.spec` payloads on root input objects.
        let mut prod_with_spec = prod.clone();
        prod_with_spec.insert(StoredObject::new(
            myapp_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "web",
                    "namespace": "apps-system",
                    "uid": "myapp-1",
                    "managedFields": [
                        {"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}},
                        {"manager": "manager", "subresource": "status", "fieldsV1": {"f:phase": {}}}
                    ]
                },
                "spec": {"replicas": 2},
                "status": {"phase": "Ready"}
            }),
        ));
        let explicit_spec = CupelSpec {
            discovery: DiscoveryPolicy {
                field_managers: vec!["manager".into()],
                ..DiscoveryPolicy::default()
            },
            ..spec
        };
        let explicit_fp = crate::discovery::discover_footprint(&target, &explicit_spec);
        let seed_explicit = sanitize_snapshot(&prod_with_spec, &explicit_fp, &explicit_spec);
        assert_eq!(
            seed_explicit.objects[&pod_key].label("app.kubernetes.io/role"),
            None
        );
        assert_eq!(
            seed_explicit.objects[&myapp_key]
                .raw
                .pointer("/spec/replicas"),
            Some(&json!(2))
        );
    }

    #[test]
    fn shared_kubebuilder_manager_preserves_foreign_configmap_data_and_root_input_spec() {
        use crate::ownership::learn_shadow_field_managers;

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
        // Root input created by a platform kubebuilder operator using generic `"manager"`.
        prod.insert(StoredObject::new(
            myapp_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "platform-app",
                    "namespace": "apps",
                    "uid": "myapp-1",
                    "labels": {"platform.io/tier": "gold"},
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}, "f:metadata": {"f:labels": {"f:platform.io/tier": {}}}}}]
                },
                "spec": {"replicas": 2}
            }),
        ));
        prod.insert(StoredObject::new(
            dep_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "platform-app-dep",
                    "namespace": "apps",
                    "uid": "dep-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "platform-app", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}}]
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
        // Unrelated ConfigMap in team-b written by another kubebuilder operator as `"manager"`.
        prod.insert(StoredObject::new(
            foreign_cm_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "other-cm",
                    "namespace": "team-b",
                    "uid": "cm-foreign-1",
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

        let mut spec = test_spec();
        spec.status_strip.clear();
        let mut fp = crate::discovery::discover_footprint(&target, &spec);
        fp.add_confirmed_managers(learn_shadow_field_managers(
            &SanitizedSeed::default(),
            &prod,
            &fp,
        ));

        let seed = sanitize_snapshot(&prod, &fp, &spec);
        // Both root input `MyApp.spec.replicas` and foreign `team-b/other-cm.data.k` stay intact!
        assert_eq!(
            seed.objects[&myapp_key].raw.pointer("/spec/replicas"),
            Some(&json!(2))
        );
        assert_eq!(
            seed.objects[&foreign_cm_key].raw.pointer("/data/k"),
            Some(&json!("v"))
        );
        assert!(seed.comanaged_field_paths.is_empty());
    }

    #[test]
    fn comanaged_pod_sidecar_image_preserves_app_container_and_skips_unsupported_selectors() {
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
                    "finalizers": ["kubernetes", "op.io/fin"],
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "ReplicaSet",
                        "name": "web-dep-rs",
                        "uid": "rs-1",
                        "controller": true
                    }],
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
                                },
                                "f:metadata": {
                                    "f:finalizers": {
                                        ".": {},
                                        "v:\"op.io/fin\"": {}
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

        let mut spec = test_spec();
        spec.status_strip.clear();
        let mut fp = crate::discovery::discover_footprint(&target, &spec);
        fp.add_confirmed_managers(["myapp-controller-manager"]);

        let seed = sanitize_snapshot(&prod, &fp, &spec);
        assert!(!seed.stripped_children.contains(&pod_key));
        let clean_pod = &seed.objects[&pod_key];
        let containers = clean_pod
            .raw
            .pointer("/spec/containers")
            .and_then(Value::as_array)
            .expect("containers preserved");
        assert_eq!(containers.len(), 2);
        assert_eq!(containers[0], json!({"name": "app", "image": "app:v1"}));
        assert_eq!(
            containers[1],
            json!({"name": "sidecar", "args": ["--proxy"]})
        );
        assert_eq!(
            clean_pod.raw.pointer("/metadata/finalizers"),
            Some(&json!(["kubernetes"]))
        );
        assert!(seed.comanaged_field_paths[&pod_key].contains(&vec![
            FieldPathSegment::field("metadata"),
            FieldPathSegment::field("finalizers"),
            FieldPathSegment::SetValue(ListKeyScalar::String("op.io/fin".into())),
        ]));
        assert!(FieldPathSegment::parse_fields_v1_key("i:0").is_none());
    }

    #[test]
    fn has_path_with_prefix_handles_exact_descendant_adjacent_and_ancestor_paths() {
        let mut set: BTreeSet<Vec<FieldPathSegment>> = BTreeSet::new();
        let prefix = vec![
            FieldPathSegment::field("spec"),
            FieldPathSegment::field("containers"),
        ];
        assert!(!has_path_with_prefix(&set, &prefix));

        // Ancestor only (`spec`) and adjacent siblings (`spec.affinity`, `spec.dnsPolicy`) must not match.
        set.insert(vec![FieldPathSegment::field("spec")]);
        set.insert(vec![
            FieldPathSegment::field("spec"),
            FieldPathSegment::field("affinity"),
        ]);
        set.insert(vec![
            FieldPathSegment::field("spec"),
            FieldPathSegment::field("dnsPolicy"),
        ]);
        assert!(!has_path_with_prefix(&set, &prefix));

        // Descendant inside `spec.containers` matches cleanly.
        let sidecar_image = vec![
            FieldPathSegment::field("spec"),
            FieldPathSegment::field("containers"),
            FieldPathSegment::ListKey(BTreeMap::from([(
                "name".into(),
                ListKeyScalar::String("sidecar".into()),
            )])),
            FieldPathSegment::field("image"),
        ];
        set.insert(sidecar_image.clone());
        assert!(has_path_with_prefix(&set, &prefix));

        // Exact match on longer prefix matches too.
        assert!(has_path_with_prefix(&set, &sidecar_image));
        let mut deeper = sidecar_image.clone();
        deeper.push(FieldPathSegment::field("nested"));
        assert!(!has_path_with_prefix(&set, &deeper));
    }

    #[test]
    fn external_status_replay_excludes_target_owned_status_and_preserves_external_slice_entries() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let widget_gvr = GvrSelector::new("example.io", "v1", "widgets");
        let route_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "r1");
        let widget_key = ObjectKey::namespaced(widget_gvr.clone(), "apps", "w1");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r1", "namespace": "apps", "uid": "r-1", "generation": 1},
                "status": {
                    "parents": [
                        {"controllerName": "minkgw.io/gw", "accepted": true},
                        {"controllerName": "other.io/gw", "accepted": true}
                    ]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            widget_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w-1", "generation": 1},
                "status": {"phase": "Ready"}
            }),
        ));

        let mut spec = test_spec();
        spec.replay_external_status.rules = vec![
            ExternalStatusRule {
                gvr: route_gvr.clone(),
                status_paths: vec![vec!["parents".into()]],
            },
            ExternalStatusRule {
                gvr: widget_gvr.clone(),
                status_paths: Vec::new(),
            },
        ];
        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([route_gvr.clone(), widget_gvr.clone()]),
            status_output_gvrs: BTreeSet::from([route_gvr.clone(), widget_gvr]),
            ..DiscoveredFootprint::default()
        };

        let seed = sanitize_snapshot(&prod, &footprint, &spec);
        // WholeStatus RBAC-discovered widget must NOT replay target's own status.
        assert!(!seed.external_status_replay_map.contains_key(&widget_key));
        // SharedSliceByField route preserves only the external controller's entry.
        assert_eq!(
            seed.external_status_replay_map.get(&route_key),
            Some(&json!({
                "parents": [{"controllerName": "other.io/gw", "accepted": true}]
            }))
        );
        assert_eq!(
            seed.external_status_slice_keys,
            BTreeMap::from([(
                route_gvr,
                BTreeMap::from([(
                    vec!["parents".to_string()],
                    BTreeSet::from(["controllerName".to_string()]),
                )]),
            )])
        );

        // If shadow writes nothing (only replayed external status exists), diff reports StatusMismatch.
        let mut shadow = ClusterSnapshot::default();
        let mut replayed_route = seed.objects[&route_key].clone();
        replayed_route.raw["status"] = seed.external_status_replay_map[&route_key].clone();
        shadow.insert(replayed_route);
        shadow.insert(seed.objects[&widget_key].clone());

        let divs = crate::diff::diff_observables(&prod, &shadow, &seed, &footprint, &spec);
        assert!(divs.iter().any(|d| {
            d.key == route_key && d.kind == cupeler_types::DivergenceKind::StatusMismatch
        }));
        assert!(divs.iter().any(|d| {
            d.key == widget_key && d.kind == cupeler_types::DivergenceKind::StatusMismatch
        }));
    }

    #[test]
    fn noise_events_and_leases_are_dropped_uniformly_without_mutating_seed_digest() {
        let ev_gvr = GvrSelector::core("v1", "events");
        let lease = crate::ownership::lease_gvr();
        let cm_gvr = GvrSelector::core("v1", "configmaps");

        let ev_key = ObjectKey::namespaced(ev_gvr, "apps", "ev-1");
        let target_lease_key =
            ObjectKey::namespaced(lease.clone(), "minkgw-system", "8f3a1b2c.example.io");
        let prefix_sibling_lease_key = ObjectKey::namespaced(
            lease.clone(),
            "minkgw-system",
            "minkgw-controller-webhook-lock",
        );
        let foreign_lease_key = ObjectKey::namespaced(lease, "minkgw-system", "other-controller");
        let cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "cfg");

        let mut prod1 = ClusterSnapshot::default();
        prod1.insert(StoredObject::new(
            cm_key.clone(),
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg", "namespace": "apps", "uid": "cm-1"}}),
        ));
        prod1.insert(StoredObject::new(
            ev_key,
            json!({"apiVersion": "v1", "kind": "Event", "metadata": {"name": "ev-1", "namespace": "apps"}}),
        ));
        prod1.insert(StoredObject::new(
            target_lease_key.clone(),
            json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "8f3a1b2c.example.io", "namespace": "minkgw-system", "managedFields": [{"manager": "manager"}]},
                "spec": {"holderIdentity": "minkgw-controller-7d8f9-abcde_1234", "renewTime": "2026-01-01T00:00:00Z"}
            }),
        ));
        prod1.insert(StoredObject::new(
            foreign_lease_key.clone(),
            json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "other-controller", "namespace": "minkgw-system"},
                "spec": {"holderIdentity": "other-pod_999", "renewTime": "2026-01-01T00:00:00Z"}
            }),
        ));

        let mut prod2 = prod1.clone();
        prod2
            .objects
            .get_mut(&foreign_lease_key)
            .expect("lease")
            .raw["spec"]["renewTime"] = json!("2026-01-01T00:00:02Z");
        // Adding a sibling Deployment Lease with a colliding prefix in target_ns must not alter digest.
        prod2.insert(StoredObject::new(
            prefix_sibling_lease_key.clone(),
            json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "minkgw-controller-webhook-lock", "namespace": "minkgw-system"},
                "spec": {"holderIdentity": "minkgw-controller-webhook-6b8f_1234", "renewTime": "2026-01-01T00:00:03Z"}
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([cm_gvr]),
            target_managers: BTreeSet::from(["minkgw-controller".into()]),
            ..DiscoveredFootprint::default()
        };
        let spec = test_spec();

        let seed1 = sanitize_snapshot(&prod1, &footprint, &spec);
        let seed2 = sanitize_snapshot(&prod2, &footprint, &spec);
        assert!(!seed1.stripped_children.contains(&target_lease_key));
        assert!(!seed1.stripped_children.contains(&foreign_lease_key));
        assert!(!seed2.stripped_children.contains(&prefix_sibling_lease_key));
        assert!(!seed1.objects.contains_key(&target_lease_key));
        assert!(!seed1.objects.contains_key(&foreign_lease_key));
        assert!(!seed2.objects.contains_key(&prefix_sibling_lease_key));
        assert_eq!(seed1.objects.len(), 1);
        assert!(seed1.objects.contains_key(&cm_key));
        assert_eq!(seed1.digest(), seed2.digest());
    }

    #[test]
    fn statefulset_pvc_is_preserved_and_multihop_operator_children_strip_transitively() {
        let sts_gvr = GvrSelector::new("apps", "v1", "statefulsets");
        let pvc_gvr = GvrSelector::core("v1", "persistentvolumeclaims");
        let cr_gvr = GvrSelector::new("example.io", "v1", "apps");
        let child1_gvr = GvrSelector::new("example.io", "v1", "backends");
        let child2_gvr = GvrSelector::core("v1", "services");

        let sts_key = ObjectKey::namespaced(sts_gvr.clone(), "apps", "db");
        let pvc_key = ObjectKey::namespaced(pvc_gvr.clone(), "apps", "data-db-0");
        let cr_key = ObjectKey::namespaced(cr_gvr.clone(), "apps", "my-app");
        let child1_key = ObjectKey::namespaced(child1_gvr.clone(), "apps", "my-app-backend");
        let child2_key = ObjectKey::namespaced(child2_gvr.clone(), "apps", "my-app-svc");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            sts_key.clone(),
            json!({"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": {"name": "db", "namespace": "apps", "uid": "sts-1"}}),
        ));
        prod.insert(StoredObject::new(
            pvc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {
                    "name": "data-db-0",
                    "namespace": "apps",
                    "uid": "pvc-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "db", "uid": "sts-1", "controller": true}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            cr_key.clone(),
            json!({"apiVersion": "example.io/v1", "kind": "App", "metadata": {"name": "my-app", "namespace": "apps", "uid": "cr-1"}}),
        ));
        prod.insert(StoredObject::new(
            child1_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Backend",
                "metadata": {
                    "name": "my-app-backend",
                    "namespace": "apps",
                    "uid": "child1-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "App", "name": "my-app", "uid": "cr-1", "controller": true}]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            child2_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "my-app-svc",
                    "namespace": "apps",
                    "uid": "child2-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "Backend", "name": "my-app-backend", "uid": "child1-1", "controller": true}]
                }
            }),
        ));

        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([sts_gvr, cr_gvr, child1_gvr.clone()]),
            output_gvrs: BTreeSet::from([pvc_gvr, child1_gvr, child2_gvr]),
            ..DiscoveredFootprint::default()
        };
        let mut spec = test_spec();
        spec.status_strip.clear();
        spec.discovery.extra_child_selectors.clear();
        spec.discovery.recovery_evidence.clear();

        let seed = sanitize_snapshot(&prod, &footprint, &spec);
        // Built-in StatefulSet -> PVC edge must survive sanitization (never deleted in prod).
        assert!(seed.objects.contains_key(&pvc_key));
        assert!(!seed.stripped_children.contains(&pvc_key));
        // Multi-hop RootCR -> Child1 -> Child2 must strip BOTH Child1 and Child2 transitively.
        assert!(seed.stripped_children.contains(&child1_key));
        assert!(seed.stripped_children.contains(&child2_key));
        assert!(!seed.objects.contains_key(&child2_key));
        assert!(seed.objects.contains_key(&cr_key));
    }

    #[test]
    fn seed_digest_canonicalizes_replay_status_and_tracks_child_classification_sets() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "s1");
        let mut seed_a = SanitizedSeed::default();
        seed_a.external_status_replay_map.insert(
            svc_key.clone(),
            json!({"conditions": [{"type": "Ready", "status": "True", "lastHeartbeatTime": "2026-01-01T00:00:00Z"}]}),
        );
        let mut seed_b = SanitizedSeed::default();
        seed_b.external_status_replay_map.insert(
            svc_key.clone(),
            json!({"conditions": [{"type": "Ready", "status": "True", "lastHeartbeatTime": "2026-12-18T00:00:00Z"}]}),
        );
        assert_eq!(seed_a.digest(), seed_b.digest());

        let mut seed_c = seed_a.clone();
        seed_c.stripped_children.insert(svc_key.clone());
        assert_ne!(seed_a.digest(), seed_c.digest());

        let mut seed_d = seed_c.clone();
        seed_d.manager_only_stripped.insert(svc_key);
        assert_ne!(seed_c.digest(), seed_d.digest());
    }

    /// A route attached to two of the target's Gateways has one status entry per
    /// parent, both with the same `controllerName`.
    #[test]
    fn shared_slice_rule_strips_every_entry_the_target_owns() {
        let rule = StatusStripRule::shared_slice_by_field(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
            vec!["status".into(), "parents".into()],
            "controllerName",
            "minkgw.io/gw",
        );
        let parent = |controller: &str, gateway: &str| json!({"controllerName": controller, "parentRef": {"name": gateway}});
        let mut raw = json!({"status": {"parents": [
            parent("minkgw.io/gw", "gw-a"),
            parent("other.io/gw", "gw-b"),
            parent("minkgw.io/gw", "gw-c"),
        ]}});
        assert!(apply_status_strip_rule(&mut raw, &rule));
        assert_eq!(
            raw,
            json!({"status": {"parents": [parent("other.io/gw", "gw-b")]}})
        );
        assert!(!apply_status_strip_rule(&mut raw, &rule));
    }

    /// Server-side apply lets two managers own one label when they agree on it.
    #[test]
    fn labels_shared_with_another_manager_are_not_stripped() {
        let gvr = GvrSelector::core("v1", "services");
        let key = ObjectKey::namespaced(gvr.clone(), "apps", "web");
        let manager = |name: &str, labels: Value| json!({"manager": name, "operation": "Apply", "apiVersion": "v1", "fieldsType": "FieldsV1", "fieldsV1": {"f:metadata": {"f:labels": labels}}});
        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "web",
                    "namespace": "apps",
                    "uid": "svc-1",
                    "labels": {"shared": "yes", "only-op": "yes"},
                    "managedFields": [
                        manager("op", json!({"f:shared": {}, "f:only-op": {}})),
                        manager("helm", json!({"f:shared": {}})),
                    ]
                }
            }),
        ));
        let footprint = DiscoveredFootprint {
            output_gvrs: BTreeSet::from([gvr]),
            explicit_field_managers: BTreeSet::from(["op".into()]),
            target_managers: BTreeSet::from(["op".into()]),
            ..DiscoveredFootprint::default()
        };

        let seed = sanitize_snapshot(&prod, &footprint, &test_spec());
        assert_eq!(
            seed.objects[&key].raw["metadata"]["labels"],
            json!({"shared": "yes"})
        );
        assert_eq!(seed.comanaged_field_paths[&key].len(), 1);
    }
}
