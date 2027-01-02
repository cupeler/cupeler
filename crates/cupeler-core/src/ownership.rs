//! Shared resource classification, JSON path traversal, and status-ownership
//! index shared across `discovery`, `sanitize`, `diff`, and `remediate`.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{
    ChildSelector, CupelSpec, GvrSelector, ObjectKey, StatusStripKind, StatusStripRule,
};
use serde_json::Value;

use crate::canonical::canonicalize_status;
use crate::discovery::{DiscoveredFootprint, is_reserved_system_manager};
use crate::sanitize::{SanitizedSeed, apply_status_strip_rule};
use crate::snapshot::{
    ClusterSnapshot, FieldPathSegment, OwnerRefSummary, StoredObject,
    extract_non_status_entry_paths,
};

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
    /// Matched solely via explicit `spec.discovery.fieldManagers`, directly or below an object that is; stripped from seed but never auto-deleted from prod.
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

pub(crate) fn is_builtin_subcontroller_edge(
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
            | ("apps/v1", "StatefulSet", "", "persistentvolumeclaims")
            | ("apps/v1", "DaemonSet", "", "pods")
            | ("v1", "ReplicationController", "", "pods")
            | ("v1", "Node", "", "pods")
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

/// Returns `true` for metadata-only paths (`metadata.labels`,
/// `metadata.annotations`, `metadata.finalizers`) that may be co-managed on a
/// root input object without ever stripping `.spec` or `.data` payloads.
#[must_use]
pub fn is_allowed_root_input_comanaged_path(path: &[FieldPathSegment]) -> bool {
    path.first().and_then(FieldPathSegment::as_field) == Some("metadata")
        && matches!(
            path.get(1).and_then(FieldPathSegment::as_field),
            Some("labels" | "annotations" | "finalizers")
        )
}

/// Returns `true` when `obj` acts as a root input object for the target
/// controller rather than a selector-matched child, a provisioned subchild of
/// another watched input, or a built-in subcontroller child.
#[must_use]
pub fn is_root_input_object(
    obj: &StoredObject,
    all_input_uids: &BTreeSet<String>,
    footprint: &DiscoveredFootprint,
    extra_selectors: &[ChildSelector],
) -> bool {
    if !footprint.allows_input(&obj.key)
        || is_namespace_gvr(&obj.key.gvr)
        || is_noise_gvr(&obj.key.gvr)
        || matches_child_selector(obj, extra_selectors)
    {
        return false;
    }
    let owner_refs = obj.owner_references();
    if owner_refs.iter().any(|r| {
        r.controller && is_builtin_subcontroller_edge(&r.api_version, &r.kind, &obj.key.gvr)
    }) {
        return false;
    }
    if footprint.allows_create(&obj.key)
        && owner_refs
            .iter()
            .any(|r| r.controller && all_input_uids.contains(&r.uid))
    {
        return false;
    }
    true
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

fn entries_match_against_boot_seed(seed_entry: &Value, shadow_entry: &Value) -> bool {
    if seed_entry.get("fieldsV1") != shadow_entry.get("fieldsV1")
        || seed_entry.get("fieldsType") != shadow_entry.get("fieldsType")
    {
        return false;
    }
    match (
        seed_entry.get("time").and_then(Value::as_str),
        shadow_entry.get("time").and_then(Value::as_str),
    ) {
        (Some(st), Some(sht)) => sht <= st,
        (None, None) => true,
        (None, Some(_)) | (Some(_), None) => false,
    }
}

fn collect_object_non_status_managers(obj: &StoredObject, out: &mut BTreeSet<String>) {
    let Some(entries) = obj
        .raw
        .pointer("/metadata/managedFields")
        .and_then(Value::as_array)
    else {
        return;
    };
    for entry in entries {
        if entry.get("subresource").and_then(Value::as_str) == Some("status") {
            continue;
        }
        if let Some(mgr) = entry.get("manager").and_then(Value::as_str)
            && !is_reserved_system_manager(mgr)
        {
            out.insert(mgr.to_string());
        }
    }
}

/// Observed non-status write evidence produced by the shadow operator inside
/// the scratch sandbox relative to the exact boot-time [`SanitizedSeed`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShadowWriteEvidence {
    /// Non-reserved managers that created new objects inside `footprint.allows_create`.
    pub created_managers: BTreeSet<String>,
    /// Non-reserved managers whose non-status `managedFields` entries or owned
    /// field values changed on surviving objects inside `footprint.allows_output`.
    pub mutated_managers: BTreeSet<String>,
    /// Object-local non-status field paths mutated inside `footprint.allows_output`
    /// by any non-reserved writer (even when another manager created child objects),
    /// keeping patch writers scoped to observed paths rather than cluster-wide ownership.
    pub changed_comanaged_paths: BTreeMap<ObjectKey, BTreeSet<Vec<FieldPathSegment>>>,
}

impl ShadowWriteEvidence {
    /// Returns the confirmed field-manager set used for child classification and
    /// `status.observedFieldManagers` (preferring creation evidence inside
    /// `footprint.allows_create`, falling back to surviving-object mutation writers).
    #[must_use]
    pub fn confirmed_managers(&self) -> BTreeSet<String> {
        if !self.created_managers.is_empty() {
            self.created_managers.clone()
        } else {
            self.mutated_managers.clone()
        }
    }
}

fn shadow_entry_is_shrunk_subset_without_time_advance(
    seed_bucket: &[&Value],
    shadow_entry: &Value,
    shadow_paths: &[Vec<FieldPathSegment>],
) -> bool {
    let shadow_time = shadow_entry.get("time").and_then(Value::as_str);
    seed_bucket.iter().any(|seed_entry| {
        if seed_entry.get("fieldsType") != shadow_entry.get("fieldsType") {
            return false;
        }
        let time_not_newer = match (seed_entry.get("time").and_then(Value::as_str), shadow_time) {
            (Some(st), Some(sht)) => sht <= st,
            (None, None) => true,
            (None, Some(_)) | (Some(_), None) => false,
        };
        if !time_not_newer {
            return false;
        }
        let seed_paths: BTreeSet<Vec<FieldPathSegment>> =
            extract_non_status_entry_paths(seed_entry)
                .into_iter()
                .collect();
        shadow_paths.iter().all(|p| seed_paths.contains(p))
    })
}

/// Zero-allocation equality check over all non-status top-level fields and
/// `metadata` excluding volatile `metadata.resourceVersion` (which
/// `prepare_blob_for_kine` strips and the scratch `kube-apiserver` replaces
/// with its own `kine` revision on read).
fn metadata_equal_ignoring_rv(a: &Value, b: &Value) -> bool {
    let (Some(am), Some(bm)) = (a.as_object(), b.as_object()) else {
        return a == b;
    };
    let a_count = am
        .keys()
        .filter(|k| k.as_str() != "resourceVersion")
        .count();
    let b_count = bm
        .keys()
        .filter(|k| k.as_str() != "resourceVersion")
        .count();
    if a_count != b_count {
        return false;
    }
    for (k, av) in am {
        if k == "resourceVersion" {
            continue;
        }
        if bm.get(k) != Some(av) {
            return false;
        }
    }
    true
}

fn non_status_body_equal_ignoring_rv(a: &Value, b: &Value) -> bool {
    let (Some(am), Some(bm)) = (a.as_object(), b.as_object()) else {
        return a == b;
    };
    let a_count = am.keys().filter(|k| k.as_str() != "status").count();
    let b_count = bm.keys().filter(|k| k.as_str() != "status").count();
    if a_count != b_count {
        return false;
    }
    for (k, av) in am {
        if k == "status" {
            continue;
        }
        let Some(bv) = bm.get(k) else {
            return false;
        };
        if k == "metadata" {
            if !metadata_equal_ignoring_rv(av, bv) {
                return false;
            }
        } else if av != bv {
            return false;
        }
    }
    true
}

/// Observes non-status writes made by the shadow operator inside the scratch
/// sandbox relative to the exact boot-time `boot_seed`.
///
/// Creation managers (`footprint.allows_create`) are kept separate from
/// surviving-object mutation writers (`footprint.allows_output`), while concrete
/// mutated `(ObjectKey, path)` pairs from all in-scope non-reserved writers are
/// captured locally in [`ShadowWriteEvidence::changed_comanaged_paths`] so
/// multi-manager operators (e.g., separate create and SSA patch managers) are
/// diffed accurately without granting patch writers cluster-wide ownership.
#[must_use]
pub fn observe_shadow_writes(
    boot_seed: &SanitizedSeed,
    shadow: &ClusterSnapshot,
    footprint: &DiscoveredFootprint,
) -> ShadowWriteEvidence {
    let mut evidence = ShadowWriteEvidence::default();

    for (key, shadow_obj) in &shadow.objects {
        if is_noise_gvr(&key.gvr) || is_namespace_gvr(&key.gvr) {
            continue;
        }
        let Some(seed_obj) = boot_seed.objects.get(key) else {
            if footprint.allows_create(key) {
                collect_object_non_status_managers(shadow_obj, &mut evidence.created_managers);
            }
            continue;
        };

        if !footprint.allows_output(key)
            || non_status_body_equal_ignoring_rv(&seed_obj.raw, &shadow_obj.raw)
        {
            continue;
        }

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

        let mut seed_index: Option<BTreeMap<ManagedFieldIdentity<'_>, Vec<&Value>>> = None;
        for entry in shadow_entries {
            let Some(id) = managed_field_identity(entry) else {
                continue;
            };
            if id.subresource == Some("status") || is_reserved_system_manager(id.manager) {
                continue;
            }
            let index = seed_index.get_or_insert_with(|| {
                let mut by_id: BTreeMap<ManagedFieldIdentity<'_>, Vec<&Value>> = BTreeMap::new();
                for seed_entry in seed_entries {
                    if let Some(seed_id) = managed_field_identity(seed_entry)
                        && seed_id.subresource != Some("status")
                    {
                        by_id.entry(seed_id).or_default().push(seed_entry);
                    }
                }
                by_id
            });
            let seed_bucket = index.get(&id).map_or(&[][..], Vec::as_slice);
            let meta_unchanged = seed_bucket
                .iter()
                .any(|seed_entry| entries_match_against_boot_seed(seed_entry, entry));

            let entry_paths = extract_non_status_entry_paths(entry);
            let mut value_changed = false;
            for path in &entry_paths {
                if is_protected_identity_path(path) {
                    continue;
                }
                if get_managed_path(&seed_obj.raw, path) != get_managed_path(&shadow_obj.raw, path)
                {
                    evidence
                        .changed_comanaged_paths
                        .entry(key.clone())
                        .or_default()
                        .insert(path.clone());
                    value_changed = true;
                }
            }

            if value_changed
                || (!meta_unchanged
                    && !shadow_entry_is_shrunk_subset_without_time_advance(
                        seed_bucket,
                        entry,
                        &entry_paths,
                    ))
            {
                evidence.mutated_managers.insert(id.manager.to_string());
            }
        }

        // Also capture fields owned by a non-reserved manager in `boot_seed`
        // that were deleted/pruned in `shadow` (removing or shrinking that entry).
        for seed_entry in seed_entries {
            let Some(id) = managed_field_identity(seed_entry) else {
                continue;
            };
            if id.subresource == Some("status") || is_reserved_system_manager(id.manager) {
                continue;
            }
            for path in extract_non_status_entry_paths(seed_entry) {
                if is_protected_identity_path(&path) {
                    continue;
                }
                if get_managed_path(&seed_obj.raw, &path)
                    != get_managed_path(&shadow_obj.raw, &path)
                {
                    evidence
                        .changed_comanaged_paths
                        .entry(key.clone())
                        .or_default()
                        .insert(path);
                }
            }
        }
    }

    evidence
}

/// Learns SSA/REST field manager names written by the shadow operator inside
/// the scratch sandbox by comparing `shadow` against the exact boot-time `boot_seed`,
/// ignoring `time` and `subresource: "status"` entries for untouched objects while
/// still detecting strictly newer shadow writes (`shadow_time > seed_time`), rejecting
/// reserved control-plane/apiserver managers, scoping to `footprint`, and preferring
/// objects newly created inside `footprint.allows_create`.
#[must_use]
pub fn learn_shadow_field_managers(
    boot_seed: &SanitizedSeed,
    shadow: &ClusterSnapshot,
    footprint: &DiscoveredFootprint,
) -> BTreeSet<String> {
    observe_shadow_writes(boot_seed, shadow, footprint).confirmed_managers()
}

/// Returns `true` if `owner`, referenced from `namespace`, is of a kind that the
/// target watches there.
pub(crate) fn is_input_reference(
    owner: &OwnerRefSummary,
    namespace: Option<&str>,
    footprint: &DiscoveredFootprint,
) -> bool {
    footprint.input_gvrs.iter().any(|g| {
        let scope_ok = footprint
            .input_scopes
            .get(g)
            .is_none_or(|sc| sc.allows_namespace(namespace));
        scope_ok
            && g.api_version() == owner.api_version
            && kind_matches_resource(&owner.kind, &g.resource)
    })
}

enum ObjectOwnershipPrecheck {
    Excluded,
    StrongImmediate,
    Pending {
        has_managed_fields: bool,
        live_ctrl_parents: Vec<String>,
        live_non_root_refs: Vec<String>,
        owns_via_deleted_input: bool,
    },
}

fn preclassify_object(
    obj: &StoredObject,
    strong_parent_uids: &BTreeSet<String>,
    all_live_uids: &BTreeSet<String>,
    footprint: &DiscoveredFootprint,
    extra_selectors: &[ChildSelector],
    recovery_evidence: &[ChildSelector],
) -> ObjectOwnershipPrecheck {
    if is_namespace_gvr(&obj.key.gvr)
        || is_noise_gvr(&obj.key.gvr)
        || matches_child_selector(obj, recovery_evidence)
    {
        return ObjectOwnershipPrecheck::Excluded;
    }
    if matches_child_selector(obj, extra_selectors) {
        return ObjectOwnershipPrecheck::StrongImmediate;
    }
    // Fail closed if malformed ownerReferences exist: do not guess ownership from
    // dangling refs or managedFields when metadata.ownerReferences could not be parsed cleanly.
    if obj.has_malformed_owner_references() || !footprint.allows_create(&obj.key) {
        return ObjectOwnershipPrecheck::Excluded;
    }

    let has_managed_fields = obj.managers().next().is_some();
    if footprint.has_confirmed_managers()
        && has_managed_fields
        && !obj.managers().any(|m| footprint.is_confirmed_manager(m))
    {
        return ObjectOwnershipPrecheck::Excluded;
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
        return ObjectOwnershipPrecheck::Excluded;
    }

    if controller_refs
        .iter()
        .any(|r| strong_parent_uids.contains(&r.uid))
    {
        return ObjectOwnershipPrecheck::StrongImmediate;
    }

    let mut live_non_root_refs_set: BTreeSet<String> = BTreeSet::new();
    for r in &owner_refs {
        if all_live_uids.contains(&r.uid) && !strong_parent_uids.contains(&r.uid) {
            live_non_root_refs_set.insert(r.uid.clone());
        }
    }

    // An orphaned child whose input parent was deleted carries a dangling
    // `controller: true` ownerReference whose apiVersion + kind match a watched input GVR.
    let owns_via_deleted_input = controller_refs.iter().any(|r| {
        !all_live_uids.contains(&r.uid)
            && is_input_reference(r, obj.key.namespace.as_deref(), footprint)
    });
    if owns_via_deleted_input && live_non_root_refs_set.is_empty() {
        return ObjectOwnershipPrecheck::StrongImmediate;
    }

    let mut live_ctrl_parents_set: BTreeSet<String> = BTreeSet::new();
    for r in &controller_refs {
        if all_live_uids.contains(&r.uid) {
            live_ctrl_parents_set.insert(r.uid.clone());
        }
    }

    ObjectOwnershipPrecheck::Pending {
        has_managed_fields,
        live_ctrl_parents: live_ctrl_parents_set.into_iter().collect(),
        live_non_root_refs: live_non_root_refs_set.into_iter().collect(),
        owns_via_deleted_input,
    }
}

fn is_explicit_manager_only(
    obj: &StoredObject,
    has_managed_fields: bool,
    footprint: &DiscoveredFootprint,
) -> bool {
    // Only explicit fieldManagers may attribute unowned children; never use
    // generic inferred container/deployment names like "manager".
    !footprint.explicit_field_managers.is_empty()
        && has_managed_fields
        && obj
            .managers()
            .all(|m| footprint.explicit_field_managers.contains(m))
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
    match preclassify_object(
        obj,
        root_input_uids,
        all_live_uids,
        footprint,
        extra_selectors,
        &[],
    ) {
        ObjectOwnershipPrecheck::Excluded => ChildOwnership::None,
        ObjectOwnershipPrecheck::StrongImmediate => ChildOwnership::Strong,
        ObjectOwnershipPrecheck::Pending {
            has_managed_fields,
            live_non_root_refs,
            ..
        } => {
            // If an object is owned by another live object outside our target's root
            // inputs (for example a Pod owning a Service), leave it untouched.
            if live_non_root_refs.is_empty()
                && is_explicit_manager_only(obj, has_managed_fields, footprint)
            {
                ChildOwnership::ManagerOnly
            } else {
                ChildOwnership::None
            }
        }
    }
}

/// Classifies all objects in `prod` with transitive `ChildOwnership::Strong`
/// resolution across multi-hop operator hierarchies (`RootCR -> Child1 -> Child2`)
/// while unconditionally excluding built-in subcontroller edges, namespaces,
/// noise resources, and `recovery_evidence` objects.
///
/// What is left is [`ChildOwnership::ManagerOnly`] if only explicit
/// `spec.discovery.fieldManagers` wrote it and all its live owners are attributed
/// to the target or are root inputs. Owners that are `ManagerOnly` themselves
/// count too, except for root inputs: those stay in the seed, because the shadow
/// run must see every input that the live target sees.
///
/// Builds a reverse ownership index in a single pass and propagates attributed
/// parent UIDs via FIFO queues (`O(N + E)` even on reverse-sorted chains or
/// owner-reference cycles).
#[must_use]
pub fn classify_all_children(
    prod: &ClusterSnapshot,
    root_input_uids: &BTreeSet<String>,
    all_live_uids: &BTreeSet<String>,
    footprint: &DiscoveredFootprint,
    extra_selectors: &[ChildSelector],
    recovery_evidence: &[ChildSelector],
) -> BTreeMap<ObjectKey, ChildOwnership> {
    struct Candidate<'a> {
        key: &'a ObjectKey,
        obj: &'a StoredObject,
        uid: Option<&'a str>,
        has_managed_fields: bool,
        live_non_root_refs: Vec<String>,
        blocking_live_refs: usize,
        is_strong: bool,
    }

    let mut strong_parent_uids = root_input_uids.clone();
    let mut classifications: BTreeMap<ObjectKey, ChildOwnership> = BTreeMap::new();
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    let mut candidates: Vec<Candidate<'_>> = Vec::new();
    let mut ctrl_children_by_parent: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut deleted_input_blockers: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (key, obj) in &prod.objects {
        match preclassify_object(
            obj,
            &strong_parent_uids,
            all_live_uids,
            footprint,
            extra_selectors,
            recovery_evidence,
        ) {
            ObjectOwnershipPrecheck::Excluded => continue,
            ObjectOwnershipPrecheck::StrongImmediate => {
                classifications.insert(key.clone(), ChildOwnership::Strong);
                if let Some(uid) = obj.uid()
                    && strong_parent_uids.insert(uid.to_string())
                {
                    queue.push_back(uid.to_string());
                }
            }
            ObjectOwnershipPrecheck::Pending {
                has_managed_fields,
                live_ctrl_parents,
                live_non_root_refs,
                owns_via_deleted_input,
            } => {
                let idx = candidates.len();
                for parent_uid in live_ctrl_parents {
                    ctrl_children_by_parent
                        .entry(parent_uid)
                        .or_default()
                        .push(idx);
                }
                let blocking_live_refs = if owns_via_deleted_input {
                    for blocker_uid in &live_non_root_refs {
                        deleted_input_blockers
                            .entry(blocker_uid.clone())
                            .or_default()
                            .push(idx);
                    }
                    live_non_root_refs.len()
                } else {
                    0
                };
                candidates.push(Candidate {
                    key,
                    obj,
                    uid: obj.uid(),
                    has_managed_fields,
                    live_non_root_refs,
                    blocking_live_refs,
                    is_strong: false,
                });
            }
        }
    }

    while let Some(parent_uid) = queue.pop_front() {
        if let Some(child_indices) = ctrl_children_by_parent.remove(&parent_uid) {
            for idx in child_indices {
                let cand = &mut candidates[idx];
                if !cand.is_strong {
                    cand.is_strong = true;
                    classifications.insert(cand.key.clone(), ChildOwnership::Strong);
                    if let Some(uid) = cand.uid
                        && strong_parent_uids.insert(uid.to_string())
                    {
                        queue.push_back(uid.to_string());
                    }
                }
            }
        }
        if let Some(blocked_indices) = deleted_input_blockers.remove(&parent_uid) {
            for idx in blocked_indices {
                let cand = &mut candidates[idx];
                if cand.is_strong || cand.blocking_live_refs == 0 {
                    continue;
                }
                cand.blocking_live_refs -= 1;
                if cand.blocking_live_refs == 0 {
                    cand.is_strong = true;
                    classifications.insert(cand.key.clone(), ChildOwnership::Strong);
                    if let Some(uid) = cand.uid
                        && strong_parent_uids.insert(uid.to_string())
                    {
                        queue.push_back(uid.to_string());
                    }
                }
            }
        }
    }

    if !footprint.explicit_field_managers.is_empty() {
        let mut manager_only: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
        let mut unattributed_owners: BTreeMap<usize, usize> = BTreeMap::new();
        let mut waiting_by_owner: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (idx, cand) in candidates.iter().enumerate() {
            if cand.is_strong
                || !is_explicit_manager_only(cand.obj, cand.has_managed_fields, footprint)
            {
                continue;
            }
            let owners = cand.live_non_root_refs.iter().map(String::as_str);
            let unattributed: Vec<_> = owners
                .filter(|uid| !strong_parent_uids.contains(*uid))
                .collect();
            if unattributed.is_empty() {
                manager_only.push_back(idx);
            } else if !cand.uid.is_some_and(|uid| root_input_uids.contains(uid)) {
                unattributed_owners.insert(idx, unattributed.len());
                for uid in unattributed {
                    waiting_by_owner.entry(uid).or_default().push(idx);
                }
            }
        }
        while let Some(idx) = manager_only.pop_front() {
            let cand = &candidates[idx];
            classifications.insert(cand.key.clone(), ChildOwnership::ManagerOnly);
            let waiting = cand.uid.and_then(|uid| waiting_by_owner.remove(uid));
            for child in waiting.into_iter().flatten() {
                if let Some(owners) = unattributed_owners.get_mut(&child) {
                    *owners -= 1;
                    if *owners == 0 {
                        manager_only.push_back(child);
                    }
                }
            }
        }
    }

    classifications
}

/// Returns all object keys in `prod` classified as [`ChildOwnership::Strong`]
/// (carrying an explicit `controller: true` `ownerReference` to a watched root
/// input CR within `footprint.allows_create`, or matching explicit
/// `extraChildSelectors`).
#[must_use]
pub fn strong_child_keys(
    prod: &ClusterSnapshot,
    footprint: &DiscoveredFootprint,
    spec: &CupelSpec,
) -> BTreeSet<ObjectKey> {
    let (_, root_input_uids) = crate::sanitize::collect_input_uid_sets(
        prod,
        footprint,
        &spec.discovery.extra_child_selectors,
        &spec.discovery.recovery_evidence,
    );
    let all_live_uids = crate::sanitize::collect_all_live_uids(prod);
    let classifications = classify_all_children(
        prod,
        &root_input_uids,
        &all_live_uids,
        footprint,
        &spec.discovery.extra_child_selectors,
        &spec.discovery.recovery_evidence,
    );
    classifications
        .into_iter()
        .filter_map(|(key, class)| (class == ChildOwnership::Strong).then_some(key))
        .collect()
}

/// Returns all object keys in `prod` (and any `extra_keys` from observation
/// frames) demonstrably owned by the target operator for scoped generic
/// field-manager quiescence and write-war attribution:
/// - keys classified as [`ChildOwnership::Strong`];
/// - keys inside `footprint.status_output_scopes` whose GVR declares
///   `WholeStatus` or was discovered via RBAC alone (including frame-only
///   `extra_keys`);
/// - for GVRs governed exclusively by `SharedSliceByField` rules, only objects
///   in `prod` whose status slice actually carries an element matching one of
///   the target's `field == value` rules (excluding other operators' objects and
///   frame-only keys).
#[must_use]
pub fn quiescence_owned_keys<'a>(
    prod: &ClusterSnapshot,
    footprint: &DiscoveredFootprint,
    spec: &CupelSpec,
    extra_keys: impl IntoIterator<Item = &'a ObjectKey>,
) -> BTreeSet<ObjectKey> {
    let mut owned = strong_child_keys(prod, footprint, spec);
    let status_ownership = StatusOwnership::new(spec, footprint);
    let gvr_is_shared_slice_only = |gvr: &GvrSelector| -> bool {
        let rules = status_ownership.rules_for(gvr);
        !rules.is_empty()
            && rules
                .iter()
                .all(|r| r.kind == StatusStripKind::SharedSliceByField)
    };
    for (key, obj) in &prod.objects {
        if !footprint.allows_status_output(key) {
            continue;
        }
        let owned_status = if gvr_is_shared_slice_only(&key.gvr) {
            status_ownership
                .rules_for(&key.gvr)
                .iter()
                .any(|rule| StatusOwnership::rule_present_in_object(obj, rule))
        } else {
            true
        };
        if owned_status {
            owned.insert(key.clone());
        }
    }
    for key in extra_keys {
        if footprint.allows_status_output(key) && !gvr_is_shared_slice_only(&key.gvr) {
            owned.insert(key.clone());
        }
    }
    owned
}

pub use cupeler_k8s_model::paths::{
    get_managed_path, get_path, match_ignore_path, parse_ignore_path, remove_ignored_path,
};

/// Pre-parsed [`IgnorePathRule`](cupeler_types::IgnorePathRule) reused across
/// child canonicalization and co-managed field diffing within a single diff pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedIgnorePathRule {
    /// Optional GVR scope (`None` matches every resource).
    pub gvr: Option<GvrSelector>,
    /// Pre-parsed path steps (`Field`, `ListKey`, and `SetValue` segments).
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
/// per diff pass, dropping empty paths or malformed `k:`/`v:` selectors.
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
    let in_conditions = slice_path.last().map(String::as_str) == Some("conditions");
    arr.iter()
        .filter(|item| item.get(field).and_then(Value::as_str) == Some(value))
        .map(|item| {
            crate::canonical::canonicalize_status_in_conditions(
                item,
                in_conditions,
                extra_volatile_keys,
            )
        })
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

    /// Returns the explicit `spec.status_strip` rules matching `gvr`, falling back
    /// to a single [`StatusStripRule::whole_status`] rule when none are configured.
    #[must_use]
    pub fn rules_for_spec(spec: &CupelSpec, gvr: &GvrSelector) -> Vec<StatusStripRule> {
        let rules: Vec<StatusStripRule> = spec
            .status_strip
            .iter()
            .filter(|rule| &rule.gvr == gvr)
            .cloned()
            .collect();
        if rules.is_empty() {
            vec![StatusStripRule::whole_status(gvr.clone())]
        } else {
            rules
        }
    }

    /// Returns `true` if `obj` currently contains non-empty controller-owned
    /// `.status` matched by `rule`.
    #[must_use]
    pub fn rule_present_in_object(obj: &StoredObject, rule: &StatusStripRule) -> bool {
        match rule.kind {
            StatusStripKind::WholeStatus => obj.raw.get("status").is_some_and(|s| {
                !s.is_null() && !s.as_object().is_some_and(serde_json::Map::is_empty)
            }),
            StatusStripKind::SharedSliceByField => {
                let (Some(field), Some(value)) = (&rule.field, &rule.value) else {
                    return false;
                };
                get_path(&obj.raw, &rule.slice_path)
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|item| {
                            item.get(field.as_str()).and_then(Value::as_str) == Some(value)
                        })
                    })
            }
        }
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
        let pod_gvr = GvrSelector::core("v1", "pods");
        let pod_key = ObjectKey::namespaced(pod_gvr.clone(), "apps", "web-0");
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
        let mut fp = DiscoveredFootprint::default();
        fp.output_gvrs.insert(pod_gvr);

        let learned = learn_shadow_field_managers(&seed, &shadow, &fp);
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

    #[test]
    fn learn_shadow_field_managers_ignores_time_drift_status_and_control_plane_writers() {
        let node_gvr = GvrSelector::core("v1", "nodes");
        let ep_gvr = GvrSelector::core("v1", "endpoints");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let cm_gvr = GvrSelector::core("v1", "configmaps");

        let node_key = ObjectKey::cluster(node_gvr.clone(), "worker-1");
        let k8s_ep_key = ObjectKey::namespaced(ep_gvr.clone(), "default", "kubernetes");
        let dep_key = ObjectKey::namespaced(dep_gvr.clone(), "apps", "web-dep");
        let foreign_cm_key = ObjectKey::namespaced(cm_gvr, "other-ns", "uncreatable-cm");

        let mut seed = SanitizedSeed::default();
        // Node in prod fallback seed has newer timestamp (`00:05`) than untouched boot-time
        // shadow entry (`00:00`), plus kubelet entry.
        seed.objects.insert(
            node_key.clone(),
            StoredObject::new(
                node_key.clone(),
                json!({
                    "apiVersion": "v1",
                    "kind": "Node",
                    "metadata": {
                        "name": "worker-1",
                        "managedFields": [
                            {
                                "manager": "kubelet",
                                "operation": "Update",
                                "apiVersion": "v1",
                                "time": "2026-12-15T00:00:00Z",
                                "fieldsType": "FieldsV1",
                                "fieldsV1": {"f:metadata": {"f:labels": {"f:kubernetes.io/hostname": {}}}}
                            },
                            {
                                "manager": "node-custom-labeler",
                                "operation": "Apply",
                                "apiVersion": "v1",
                                "time": "2026-12-15T00:05:00Z",
                                "fieldsType": "FieldsV1",
                                "fieldsV1": {"f:metadata": {"f:labels": {"f:role": {}}}}
                            }
                        ]
                    }
                }),
            ),
        );

        let mut shadow = ClusterSnapshot::default();
        // Shadow Node holds boot-time `node-custom-labeler` entry (`00:00` <= `00:05`) plus kubelet `/status` and advancing kubelet timestamp.
        shadow.insert(StoredObject::new(
            node_key,
            json!({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {
                    "name": "worker-1",
                    "managedFields": [
                        {
                            "manager": "kubelet",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "time": "2026-12-15T00:05:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:kubernetes.io/hostname": {}}}}
                        },
                        {
                            "manager": "kubelet",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "subresource": "status",
                            "time": "2026-12-15T00:05:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:status": {"f:conditions": {}}}
                        },
                        {
                            "manager": "custom-status-writer",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "subresource": "status",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:status": {"f:phase": {}}}
                        },
                        {
                            "manager": "node-custom-labeler",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "time": "2026-12-15T00:00:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:role": {}}}}
                        }
                    ]
                }
            }),
        ));
        // Scratch kube-apiserver creates default/kubernetes Endpoints and ConfigMap outside creatable scope.
        shadow.insert(StoredObject::new(
            k8s_ep_key,
            json!({
                "apiVersion": "v1",
                "kind": "Endpoints",
                "metadata": {
                    "name": "kubernetes",
                    "namespace": "default",
                    "managedFields": [{"manager": "kube-apiserver", "fieldsV1": {"f:subsets": {}}}]
                }
            }),
        ));
        shadow.insert(StoredObject::new(
            foreign_cm_key,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "uncreatable-cm",
                    "namespace": "other-ns",
                    "managedFields": [{"manager": "unrelated-creator", "fieldsV1": {"f:data": {}}}]
                }
            }),
        ));

        let mut fp = DiscoveredFootprint::default();
        fp.output_gvrs.insert(node_gvr);
        fp.output_gvrs.insert(ep_gvr.clone());
        fp.creatable_output_scopes
            .insert(ep_gvr, crate::discovery::ResourceScope::Cluster);
        fp.output_gvrs.insert(dep_gvr.clone());
        fp.creatable_output_scopes.insert(
            dep_gvr,
            crate::discovery::ResourceScope::Namespaces(BTreeSet::from(["apps".into()])),
        );

        // None of kubelet (timestamp drift + /status), custom-status-writer (/status),
        // kube-apiserver (reserved), or unrelated-creator (outside creatable scope) are learned!
        assert!(learn_shadow_field_managers(&seed, &shadow, &fp).is_empty());

        // When the target creates a Deployment inside its creatable scope, only created
        // non-reserved managers inside creatable scope are learned (preferring created evidence).
        shadow.insert(StoredObject::new(
            dep_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps",
                    "managedFields": [
                        {"manager": "manager", "fieldsV1": {"f:spec": {}}},
                        {"manager": "kube-controller-manager", "subresource": "status", "fieldsV1": {"f:status": {}}}
                    ]
                }
            }),
        ));
        assert_eq!(
            learn_shadow_field_managers(&seed, &shadow, &fp),
            BTreeSet::from(["manager".to_string()])
        );
    }

    #[test]
    fn observe_shadow_writes_keeps_comanaged_path_evidence_alongside_separate_creator_manager() {
        let svc_gvr = GvrSelector::core("v1", "services");
        let child_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "child-svc");
        let shared_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "shared-svc");
        let deleted_field_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "pruned-svc");
        let untouched_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "untouched-svc");

        let mut seed = SanitizedSeed::default();
        seed.objects.insert(
            shared_svc_key.clone(),
            StoredObject::new(
                shared_svc_key.clone(),
                json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": "shared-svc",
                        "namespace": "apps",
                        "labels": {"existing": "keep", "synced": "old"},
                        "managedFields": [{
                            "manager": "kubectl-apply",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "time": "2026-12-15T00:00:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:existing": {}, "f:synced": {}}}}
                        }]
                    }
                }),
            ),
        );
        seed.objects.insert(
            deleted_field_svc_key.clone(),
            StoredObject::new(
                deleted_field_svc_key.clone(),
                json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": "pruned-svc",
                        "namespace": "apps",
                        "labels": {"legacy": "remove-me"},
                        "managedFields": [{
                            "manager": "label-patcher",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:legacy": {}}}}
                        }]
                    }
                }),
            ),
        );
        seed.objects.insert(
            untouched_svc_key.clone(),
            StoredObject::new(
                untouched_svc_key.clone(),
                json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": "untouched-svc",
                        "namespace": "apps",
                        "labels": {"other": "stay"},
                        "managedFields": [{
                            "manager": "label-patcher",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:other": {}}}}
                        }]
                    }
                }),
            ),
        );

        let mut shadow = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        // `svc-creator` creates child Service.
        shadow.insert(StoredObject::new(
            child_svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "child-svc",
                    "namespace": "apps",
                    "managedFields": [{
                        "manager": "svc-creator",
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:spec": {"f:type": {}}}
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        // `label-patcher` takes over `synced` on `shared-svc`, shrinking `kubectl-apply` to `existing`.
        shadow.insert(StoredObject::new(
            shared_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "shared-svc",
                    "namespace": "apps",
                    "labels": {"existing": "keep", "synced": "true"},
                    "managedFields": [
                        {
                            "manager": "kubectl-apply",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "time": "2026-12-15T00:00:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:existing": {}}}}
                        },
                        {
                            "manager": "label-patcher",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "time": "2026-12-15T00:01:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:synced": {}}}}
                        }
                    ]
                }
            }),
        ));
        // `pruned-svc` has `legacy` removed and its `label-patcher` entry dropped.
        shadow.insert(StoredObject::new(
            deleted_field_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "pruned-svc",
                    "namespace": "apps"
                }
            }),
        ));

        let mut fp = DiscoveredFootprint::default();
        fp.output_gvrs.insert(svc_gvr.clone());
        fp.creatable_output_scopes
            .insert(svc_gvr, crate::discovery::ResourceScope::Cluster);

        let evidence = observe_shadow_writes(&seed, &shadow, &fp);
        // Creation evidence stays clean for child classification (`svc-creator` only).
        assert_eq!(
            evidence.confirmed_managers(),
            BTreeSet::from(["svc-creator".to_string()])
        );
        // `kubectl-apply` was only shrunk by takeover and must NOT appear in `mutated_managers`.
        assert_eq!(
            evidence.mutated_managers,
            BTreeSet::from(["label-patcher".to_string()])
        );
        // Object-local path evidence captures both the patched label and the deleted label,
        // without touching `untouched-svc`!
        assert_eq!(
            evidence.changed_comanaged_paths.get(&shared_svc_key),
            Some(&BTreeSet::from([vec![
                FieldPathSegment::field("metadata"),
                FieldPathSegment::field("labels"),
                FieldPathSegment::field("synced"),
            ]]))
        );
        assert_eq!(
            evidence.changed_comanaged_paths.get(&deleted_field_svc_key),
            Some(&BTreeSet::from([vec![
                FieldPathSegment::field("metadata"),
                FieldPathSegment::field("labels"),
                FieldPathSegment::field("legacy"),
            ]]))
        );
        assert!(
            !evidence
                .changed_comanaged_paths
                .contains_key(&untouched_svc_key)
        );
    }

    #[test]
    fn classify_all_children_handles_reverse_sorted_chain_and_owner_cycles() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let root_gvr = GvrSelector::new("example.io", "v1", "widgets");
        let mut prod = ClusterSnapshot::default();
        let mut all_live_uids = BTreeSet::new();

        // Root input widget.
        prod.insert(StoredObject::new(
            ObjectKey::namespaced(root_gvr.clone(), "apps", "z-root"),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "z-root", "namespace": "apps", "uid": "uid-root"}
            }),
        ));
        all_live_uids.insert("uid-root".to_string());

        // Reverse-sorted 64-hop chain: `c-000` is owned by `c-001`, ..., `c-063` is owned by `z-root`.
        // In BTreeMap order, every child sorts lexicographically BEFORE its parent.
        let depth = 64usize;
        let mut chain_keys = Vec::new();
        for i in 0..depth {
            let name = format!("c-{i:03}");
            let uid = format!("uid-c-{i:03}");
            let (parent_api, parent_kind, parent_name, parent_uid) = if i + 1 == depth {
                (
                    "example.io/v1".to_string(),
                    "Widget".to_string(),
                    "z-root".to_string(),
                    "uid-root".to_string(),
                )
            } else {
                (
                    "v1".to_string(),
                    "ConfigMap".to_string(),
                    format!("c-{:03}", i + 1),
                    format!("uid-c-{:03}", i + 1),
                )
            };
            let key = ObjectKey::namespaced(cm_gvr.clone(), "apps", name.clone());
            prod.insert(StoredObject::new(
                key.clone(),
                json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": name,
                        "namespace": "apps",
                        "uid": uid,
                        "ownerReferences": [{
                            "apiVersion": parent_api,
                            "kind": parent_kind,
                            "name": parent_name,
                            "uid": parent_uid,
                            "controller": true
                        }]
                    }
                }),
            ));
            all_live_uids.insert(format!("uid-c-{i:03}"));
            chain_keys.push(key);
        }

        // Disconnected owner-reference cycle `cyc-a <-> cyc-b` (neither rooted in input -> None).
        let cyc_a = ObjectKey::namespaced(cm_gvr.clone(), "apps", "cyc-a");
        let cyc_b = ObjectKey::namespaced(cm_gvr.clone(), "apps", "cyc-b");
        prod.insert(StoredObject::new(
            cyc_a.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "cyc-a",
                    "namespace": "apps",
                    "uid": "uid-cyc-a",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "cyc-b",
                        "uid": "uid-cyc-b",
                        "controller": true
                    }]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            cyc_b.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "cyc-b",
                    "namespace": "apps",
                    "uid": "uid-cyc-b",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "cyc-a",
                        "uid": "uid-cyc-a",
                        "controller": true
                    }]
                }
            }),
        ));
        all_live_uids.insert("uid-cyc-a".into());
        all_live_uids.insert("uid-cyc-b".into());

        // Rooted cycle `rcyc-a -> rcyc-b -> rcyc-a` with `rcyc-a` also owned by `uid-root` -> both Strong, terminates cleanly.
        let rcyc_a = ObjectKey::namespaced(cm_gvr.clone(), "apps", "rcyc-a");
        let rcyc_b = ObjectKey::namespaced(cm_gvr.clone(), "apps", "rcyc-b");
        prod.insert(StoredObject::new(
            rcyc_a.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "rcyc-a",
                    "namespace": "apps",
                    "uid": "uid-rcyc-a",
                    "ownerReferences": [
                        {"apiVersion": "example.io/v1", "kind": "Widget", "name": "z-root", "uid": "uid-root", "controller": true},
                        {"apiVersion": "v1", "kind": "ConfigMap", "name": "rcyc-b", "uid": "uid-rcyc-b", "controller": true}
                    ]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            rcyc_b.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "rcyc-b",
                    "namespace": "apps",
                    "uid": "uid-rcyc-b",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "rcyc-a",
                        "uid": "uid-rcyc-a",
                        "controller": true
                    }]
                }
            }),
        ));
        all_live_uids.insert("uid-rcyc-a".into());
        all_live_uids.insert("uid-rcyc-b".into());

        let mut fp = DiscoveredFootprint::default();
        fp.input_gvrs.insert(root_gvr);
        fp.output_gvrs.insert(cm_gvr.clone());
        fp.creatable_output_scopes
            .insert(cm_gvr, crate::discovery::ResourceScope::Cluster);
        let root_uids = BTreeSet::from(["uid-root".to_string()]);

        let classified = classify_all_children(&prod, &root_uids, &all_live_uids, &fp, &[], &[]);
        for key in &chain_keys {
            assert_eq!(
                classified.get(key),
                Some(&ChildOwnership::Strong),
                "reverse-sorted chain child {key} must classify Strong"
            );
        }
        assert_eq!(classified.get(&rcyc_a), Some(&ChildOwnership::Strong));
        assert_eq!(classified.get(&rcyc_b), Some(&ChildOwnership::Strong));
        assert!(!classified.contains_key(&cyc_a));
        assert!(!classified.contains_key(&cyc_b));
    }

    #[test]
    fn fast_path_ignores_resource_version_and_status_while_detecting_real_mutations() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "shared");
        let base_raw = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "shared",
                "namespace": "apps",
                "resourceVersion": "41289",
                "labels": {"env": "prod"},
                "managedFields": [{
                    "manager": "other-op",
                    "operation": "Apply",
                    "fieldsV1": {"f:data": {"f:k": {}}}
                }]
            },
            "data": {"k": "v1"}
        });
        let kine_readback_raw = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "shared",
                "namespace": "apps",
                "resourceVersion": "7",
                "labels": {"env": "prod"},
                "managedFields": [{
                    "manager": "other-op",
                    "operation": "Apply",
                    "fieldsV1": {"f:data": {"f:k": {}}}
                }]
            },
            "data": {"k": "v1"},
            "status": {"phase": "Ready"}
        });
        assert!(
            non_status_body_equal_ignoring_rv(&base_raw, &kine_readback_raw),
            "only resourceVersion and status differed; fast path must skip"
        );

        let mut mutated = kine_readback_raw.clone();
        mutated["data"]["k"] = json!("v2");
        assert!(!non_status_body_equal_ignoring_rv(&base_raw, &mutated));

        let mut mf_touched = kine_readback_raw.clone();
        mf_touched["metadata"]["managedFields"][0]["time"] = json!("2026-12-19T06:00:00Z");
        assert!(!non_status_body_equal_ignoring_rv(&base_raw, &mf_touched));

        // End-to-end observe_shadow_writes with different resourceVersion produces empty evidence.
        let mut seed = SanitizedSeed::default();
        seed.objects
            .insert(cm_key.clone(), StoredObject::new(cm_key.clone(), base_raw));
        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(cm_key.clone(), kine_readback_raw));
        let mut fp = DiscoveredFootprint::default();
        fp.output_gvrs.insert(cm_gvr.clone());
        fp.output_scopes
            .insert(cm_gvr, crate::discovery::ResourceScope::Cluster);
        let ev = observe_shadow_writes(&seed, &shadow, &fp);
        assert!(ev.mutated_managers.is_empty());
        assert!(ev.changed_comanaged_paths.is_empty());
    }

    #[test]
    fn quiescence_owned_keys_includes_strong_children_and_status_outputs_only() {
        let cr_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let deploy_gvr = GvrSelector::new("apps", "v1", "deployments");
        let cm_gvr = GvrSelector::core("v1", "configmaps");

        let cr_key = ObjectKey::namespaced(cr_gvr.clone(), "apps", "app-a");
        let child_deploy = ObjectKey::namespaced(deploy_gvr.clone(), "apps", "app-a-web");
        let unrelated_cm = ObjectKey::namespaced(cm_gvr.clone(), "apps", "other-op-cm");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            cr_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {"name": "app-a", "namespace": "apps", "uid": "uid-cr-a"}
            }),
        ));
        prod.insert(StoredObject::new(
            child_deploy.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "app-a-web",
                    "namespace": "apps",
                    "uid": "uid-dep-a",
                    "ownerReferences": [{
                        "apiVersion": "example.io/v1",
                        "kind": "MyApp",
                        "name": "app-a",
                        "uid": "uid-cr-a",
                        "controller": true
                    }]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            unrelated_cm.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "other-op-cm",
                    "namespace": "apps",
                    "uid": "uid-other-cm",
                    "managedFields": [{"manager": "manager", "operation": "Apply"}]
                }
            }),
        ));

        let mut fp = DiscoveredFootprint::default();
        fp.input_gvrs.insert(cr_gvr.clone());
        fp.status_output_gvrs.insert(cr_gvr.clone());
        fp.status_output_scopes
            .insert(cr_gvr, crate::discovery::ResourceScope::Cluster);
        fp.output_gvrs.insert(deploy_gvr.clone());
        fp.creatable_output_scopes
            .insert(deploy_gvr, crate::discovery::ResourceScope::Cluster);
        fp.output_gvrs.insert(cm_gvr.clone());
        fp.creatable_output_scopes
            .insert(cm_gvr, crate::discovery::ResourceScope::Cluster);
        fp.add_confirmed_managers(["manager"]);

        let spec: CupelSpec =
            serde_json::from_value(json!({"targetRef": {"name": "op"}})).expect("spec");
        let owned = quiescence_owned_keys(&prod, &fp, &spec, std::iter::empty());
        assert!(owned.contains(&child_deploy));
        assert!(owned.contains(&cr_key));
        assert!(!owned.contains(&unrelated_cm));

        // SharedSliceByField GVR (HTTPRoute) must only include objects carrying the target's
        // controllerName slice entry — excluding another operator's HTTPRoute and frame-only keys.
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "httproutes");
        let own_route = ObjectKey::namespaced(route_gvr.clone(), "team-a", "my-route");
        let other_route = ObjectKey::namespaced(route_gvr.clone(), "team-b", "other-route");
        let frame_only_route = ObjectKey::namespaced(route_gvr.clone(), "team-b", "deleted-route");
        let frame_only_cr = ObjectKey::namespaced(
            GvrSelector::new("example.io", "v1", "myapps"),
            "apps",
            "app-b",
        );

        prod.insert(StoredObject::new(
            own_route.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"name": "my-route", "namespace": "team-a", "uid": "uid-r-a"},
                "status": {
                    "parents": [
                        {"controllerName": "example.com/controller-a", "conditions": []}
                    ]
                }
            }),
        ));
        prod.insert(StoredObject::new(
            other_route.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"name": "other-route", "namespace": "team-b", "uid": "uid-r-b"},
                "status": {
                    "parents": [
                        {"controllerName": "example.com/controller-b", "conditions": []}
                    ]
                }
            }),
        ));
        fp.status_output_gvrs.insert(route_gvr.clone());
        fp.status_output_scopes
            .insert(route_gvr.clone(), crate::discovery::ResourceScope::Cluster);
        let mut shared_spec = spec;
        shared_spec.status_strip = vec![StatusStripRule {
            gvr: route_gvr,
            kind: StatusStripKind::SharedSliceByField,
            slice_path: vec!["status".into(), "parents".into()],
            field: Some("controllerName".into()),
            value: Some("example.com/controller-a".into()),
        }];
        let extra = [&other_route, &frame_only_route, &frame_only_cr];
        let owned_shared = quiescence_owned_keys(&prod, &fp, &shared_spec, extra);
        assert!(owned_shared.contains(&own_route));
        assert!(
            !owned_shared.contains(&other_route),
            "another operator's HTTPRoute must not be attributed under SharedSliceByField"
        );
        assert!(
            !owned_shared.contains(&frame_only_route),
            "frame-only keys of a SharedSliceByField GVR must not be attributed"
        );
        assert!(
            owned_shared.contains(&frame_only_cr),
            "RBAC-discovered WholeStatus CR keys remain attributed including frame-only keys"
        );
    }

    /// Object named `<resource>/<name>` in a cluster where every `v1` kind but
    /// `apps` is creatable by the target, and only `apps` and `services` are
    /// watched. Owners are `(object, controller)`; those never inserted are
    /// deleted ones.
    fn insert_owned(
        prod: &mut ClusterSnapshot,
        object: &str,
        managers: &[&str],
        owners: &[(&str, bool)],
    ) {
        let kind = |object: &str| match object.split_once('/').expect("resource/name").0 {
            "apps" => "App",
            "services" => "Service",
            "configmaps" => "ConfigMap",
            other => panic!("unexpected resource {other}"),
        };
        let managers: Vec<_> = managers.iter().map(|m| json!({"manager": m})).collect();
        let owners: Vec<_> = owners
            .iter()
            .map(|(owner, controller)| {
                json!({
                    "apiVersion": "v1",
                    "kind": kind(owner),
                    "name": owner.split_once('/').expect("resource/name").1,
                    "uid": owner,
                    "controller": controller,
                })
            })
            .collect();
        let (resource, name) = object.split_once('/').expect("resource/name");
        prod.insert(StoredObject::new(
            ObjectKey::namespaced(GvrSelector::core("v1", resource), "ns", name),
            json!({
                "apiVersion": "v1",
                "kind": kind(object),
                "metadata": {
                    "name": name,
                    "namespace": "ns",
                    "uid": object,
                    "managedFields": managers,
                    "ownerReferences": owners,
                }
            }),
        ));
    }

    /// Returns the attributed objects, as `(strong, manager only)`, with `op` as
    /// explicit field manager.
    fn classify_owned(prod: &ClusterSnapshot) -> (Vec<String>, Vec<String>) {
        let core = |resource: &str| GvrSelector::core("v1", resource);
        let fp = DiscoveredFootprint {
            input_gvrs: ["apps", "services"].map(core).into(),
            output_gvrs: ["configmaps", "services"].map(core).into(),
            explicit_field_managers: BTreeSet::from(["op".into()]),
            ..DiscoveredFootprint::default()
        };
        let (_, roots) = crate::sanitize::collect_input_uid_sets(prod, &fp, &[], &[]);
        let live = crate::sanitize::collect_all_live_uids(prod);
        let classified = classify_all_children(prod, &roots, &live, &fp, &[], &[]);
        let with = |ownership| {
            let matching = classified.iter().filter(|(_, o)| **o == ownership);
            matching
                .map(|(key, _)| format!("{}/{}", key.gvr.resource, key.name))
                .collect()
        };
        (
            with(ChildOwnership::Strong),
            with(ChildOwnership::ManagerOnly),
        )
    }

    /// An object recognized only by field manager passes ownership on to what the
    /// same manager wrote alone, but nothing below it becomes deletable.
    #[test]
    fn manager_only_ownership_carries_down_owner_chains() {
        let mut prod = ClusterSnapshot::default();
        let mut insert = |object: &str, managers: &[&str], owners: &[(&str, bool)]| {
            insert_owned(&mut prod, object, managers, owners);
        };
        // Each child sorts before its parent, so one pass in key order cannot be
        // enough.
        insert("configmaps/z-parent", &["op"], &[]);
        insert(
            "configmaps/y-child",
            &["op"],
            &[("configmaps/z-parent", true)],
        );
        insert(
            "configmaps/x-linked",
            &["op"],
            &[("configmaps/y-child", false)],
        );
        insert("apps/live", &["user"], &[]);
        let all_attributed = [("apps/live", false), ("configmaps/z-parent", true)];
        insert("configmaps/shared", &["op"], &all_attributed);

        // The shadow run could not reproduce what others wrote.
        let parent = [("configmaps/z-parent", true)];
        insert("configmaps/edited", &["op", "user"], &parent);
        insert(
            "configmaps/below-edited",
            &["op"],
            &[("configmaps/edited", true)],
        );
        insert("configmaps/external", &["user"], &[]);
        let external = ("configmaps/external", false);
        insert(
            "configmaps/held-by-external",
            &["op"],
            &[external, parent[0]],
        );
        insert(
            "configmaps/cycle-a",
            &["op"],
            &[("configmaps/cycle-b", true)],
        );
        insert(
            "configmaps/cycle-b",
            &["op"],
            &[("configmaps/cycle-a", true)],
        );

        let (strong, manager_only) = classify_owned(&prod);
        assert_eq!(strong, [""; 0]);
        let expected = ["shared", "x-linked", "y-child", "z-parent"];
        assert_eq!(
            manager_only,
            expected.map(|name| format!("configmaps/{name}"))
        );
    }

    /// The shadow run must see every input that the live target sees. Otherwise,
    /// it lacks children that are not leftovers.
    #[test]
    fn manager_only_ownership_does_not_carry_down_to_inputs() {
        let mut prod = ClusterSnapshot::default();
        let mut insert = |object: &str, managers: &[&str], owners: &[(&str, bool)]| {
            insert_owned(&mut prod, object, managers, owners);
        };
        insert("configmaps/parent", &["op"], &[]);
        insert(
            "services/controlled",
            &["op"],
            &[("configmaps/parent", true)],
        );
        insert("services/linked", &["op"], &[("configmaps/parent", false)]);
        insert("configmaps/leaf", &["op"], &[("services/controlled", true)]);

        insert("apps/live", &["user"], &[]);
        insert("services/alone", &["op"], &[]);
        insert("services/of-live", &["op"], &[("apps/live", false)]);

        let (strong, manager_only) = classify_owned(&prod);
        assert_eq!(strong, ["configmaps/leaf"]);
        let expected = ["configmaps/parent", "services/alone", "services/of-live"];
        assert_eq!(manager_only, expected);
    }

    /// An owner that is not the controller does not say who made an object, but
    /// it must belong to the target before the object can count as an orphan.
    #[test]
    fn orphans_are_strong_once_all_live_owners_are() {
        let mut prod = ClusterSnapshot::default();
        let mut insert = |object: &str, owners: &[(&str, bool)]| {
            insert_owned(&mut prod, object, &["op", "user"], owners);
        };
        let deleted = ("apps/deleted", true);
        insert("apps/live", &[]);
        insert("configmaps/child", &[("apps/live", true)]);
        insert("configmaps/external", &[]);
        // Sorts before the owner that it waits for.
        insert(
            "configmaps/abandoned",
            &[deleted, ("configmaps/child", false)],
        );
        insert(
            "configmaps/held",
            &[deleted, ("configmaps/external", false)],
        );
        insert("configmaps/linked", &[("configmaps/child", false)]);

        let (strong, manager_only) = classify_owned(&prod);
        assert_eq!(strong, ["configmaps/abandoned", "configmaps/child"]);
        assert_eq!(manager_only, [""; 0]);
    }
}
