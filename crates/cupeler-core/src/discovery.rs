//! Auto-discovery of a target operator's watched input GVRs, candidate
//! output GVRs, controller-owned `.status` subresources, and SSA field managers.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{AssayMode, CupelSpec, GvrSelector};

use crate::ownership::is_noise_resource;

/// Single RBAC policy rule bound to the target controller's `ServiceAccount`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RbacRule {
    /// Allowed API groups (`""` for core).
    pub api_groups: Vec<String>,
    /// Allowed resources (e.g., `"tcproutes"`, `"tcproutes/status"`).
    pub resources: Vec<String>,
    /// Allowed verbs (e.g., `"get"`, `"list"`, `"watch"`, `"patch"`).
    pub verbs: Vec<String>,
    /// `None` for a `ClusterRoleBinding`, `Some(ns)` for a namespaced `RoleBinding`.
    pub namespace: Option<String>,
    /// Optional `resourceNames` restriction; empty means all names.
    pub resource_names: Vec<String>,
}

/// Introspected metadata for the target controller `Deployment`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControllerTargetInfo {
    /// Target workload `metadata.name`.
    pub deployment_name: String,
    /// Target workload `metadata.namespace`.
    pub namespace: String,
    /// `ServiceAccount` name mounted by the target workload.
    pub service_account: String,
    /// Primary container name.
    pub container_name: String,
    /// Container image reference.
    pub image: String,
    /// Container command-line arguments.
    pub args: Vec<String>,
    /// Aggregated RBAC rules granted to `service_account`.
    pub rbac_rules: Vec<RbacRule>,
    /// Optional preferred API versions reported by API discovery (`(group, resource) -> version`).
    pub served_versions: BTreeMap<(String, String), String>,
    /// Resource `(group, resource)` pairs reported by API discovery without the
    /// `list` verb (excluded before version resolution and snapshotting).
    pub non_listable_resources: BTreeSet<(String, String)>,
}

impl ControllerTargetInfo {
    /// Returns the union [`ResourceScope`] granted by the target workload's
    /// `ServiceAccount` RBAC for `required_any_verb` on `gvr` (and optional `subresource`),
    /// ignoring `resourceNames`-restricted rules.
    #[must_use]
    pub fn granted_scope_for_gvr(
        &self,
        gvr: &GvrSelector,
        required_any_verb: &[&str],
        subresource: Option<&str>,
    ) -> Option<ResourceScope> {
        let wanted_resource = match subresource {
            Some(sub) => format!("{}/{sub}", gvr.resource),
            None => gvr.resource.clone(),
        };
        let wildcard_subresource = subresource.map(|sub| format!("*/{sub}"));

        let mut scope: Option<ResourceScope> = None;
        for rule in &self.rbac_rules {
            if !rule.resource_names.is_empty() {
                continue;
            }
            let group_ok = rule.api_groups.iter().any(|g| g == "*" || g == &gvr.group);
            let res_ok = rule.resources.iter().any(|r| {
                r == "*"
                    || *r == wanted_resource
                    || wildcard_subresource.as_ref().is_some_and(|w| r == w)
            });
            let verb_ok = required_any_verb
                .iter()
                .any(|req| rule.verbs.iter().any(|v| v == "*" || v == *req));
            if group_ok && res_ok && verb_ok {
                match &mut scope {
                    None => scope = Some(ResourceScope::from_namespace(rule.namespace.as_deref())),
                    Some(existing) => existing.merge(rule.namespace.as_deref()),
                }
            }
        }
        scope
    }

    /// Returns `true` if the target workload's `ServiceAccount` RBAC grants any
    /// verb in `required_any_verb` on `gvr` (and optional `subresource`) within
    /// `object_ns` (`None` requires a cluster-scoped `ClusterRoleBinding` rule).
    #[must_use]
    pub fn allows_gvr(
        &self,
        gvr: &GvrSelector,
        object_ns: Option<&str>,
        required_any_verb: &[&str],
        subresource: Option<&str>,
    ) -> bool {
        self.granted_scope_for_gvr(gvr, required_any_verb, subresource)
            .is_some_and(|sc| sc.allows_namespace(object_ns))
    }

    /// Returns `true` if the target workload's `ServiceAccount` RBAC authorizes
    /// named `DELETE` of `key` (requiring `"delete"`, not `"deletecollection"`).
    #[must_use]
    pub fn can_delete_object(&self, key: &cupeler_types::ObjectKey) -> bool {
        self.allows_gvr(&key.gvr, key.namespace.as_deref(), &["delete"], None)
    }

    /// Returns `true` if the target workload's `ServiceAccount` RBAC authorizes
    /// both named `get` on `key` and updating/patching the `/status` subresource
    /// (or main resource when no `/status` subresource is enabled) of `key`.
    #[must_use]
    pub fn can_strip_status(&self, key: &cupeler_types::ObjectKey) -> bool {
        self.allows_gvr(&key.gvr, key.namespace.as_deref(), &["get"], None)
            && (self.allows_gvr(
                &key.gvr,
                key.namespace.as_deref(),
                &["update", "patch"],
                Some("status"),
            ) || self.allows_gvr(
                &key.gvr,
                key.namespace.as_deref(),
                &["update", "patch"],
                None,
            ))
    }
}

/// Validates that any explicit discovery selectors/GVRs in `spec` stay within
/// the target controller's granted RBAC permissions.
pub fn validate_discovery_rbac(
    target: &ControllerTargetInfo,
    spec: &CupelSpec,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let read_verbs = ["get", "list", "watch"];
    let write_verbs = ["create", "update", "patch", "delete", "deletecollection"];
    let delete_verbs = ["delete"];
    let status_write_verbs = ["update", "patch"];

    for gvr in &spec.discovery.extra_input_gvrs {
        if is_non_listable(target, &gvr.group, &gvr.resource) {
            errors.push(format!(
                "extraInputGvr `{gvr}` is non-listable and cannot be snapshotted"
            ));
            continue;
        }
        if target
            .granted_scope_for_gvr(gvr, &read_verbs, None)
            .is_none()
        {
            errors.push(format!(
                "target ServiceAccount is not authorized to read extraInputGvr `{gvr}`"
            ));
        }
    }

    for gvr in &spec.discovery.extra_output_gvrs {
        if is_non_listable(target, &gvr.group, &gvr.resource) {
            errors.push(format!(
                "extraOutputGvr `{gvr}` is non-listable and cannot be snapshotted"
            ));
            continue;
        }
        if target
            .granted_scope_for_gvr(gvr, &write_verbs, None)
            .is_none()
        {
            errors.push(format!(
                "target ServiceAccount is not authorized to write extraOutputGvr `{gvr}`"
            ));
        }
    }

    for sel in &spec.discovery.extra_child_selectors {
        if is_non_listable(target, &sel.gvr.group, &sel.gvr.resource) {
            errors.push(format!(
                "extraChildSelector `{}` is non-listable and cannot be snapshotted",
                sel.gvr
            ));
            continue;
        }
        let ns_scope = sel.namespace.as_deref();
        if !target.allows_gvr(&sel.gvr, ns_scope, &read_verbs, None) {
            errors.push(format!(
                "target ServiceAccount is not authorized to read extraChildSelector `{}` in scope {:?}",
                sel.gvr, sel.namespace
            ));
        }
        let needed_write = if spec.mode == AssayMode::Remediate {
            &delete_verbs[..]
        } else {
            &write_verbs[..]
        };
        if !target.allows_gvr(&sel.gvr, ns_scope, needed_write, None) {
            errors.push(format!(
                "target ServiceAccount is not authorized to mutate/delete extraChildSelector `{}` in scope {:?}",
                sel.gvr, sel.namespace
            ));
        }
    }

    for sel in &spec.discovery.recovery_evidence {
        if is_non_listable(target, &sel.gvr.group, &sel.gvr.resource) {
            errors.push(format!(
                "recoveryEvidence `{}` is non-listable and cannot be snapshotted",
                sel.gvr
            ));
            continue;
        }
        let ns_scope = sel.namespace.as_deref();
        if !target.allows_gvr(&sel.gvr, ns_scope, &read_verbs, None) {
            errors.push(format!(
                "target ServiceAccount is not authorized to read recoveryEvidence `{}` in scope {:?}",
                sel.gvr, sel.namespace
            ));
        }
    }

    for rule in &spec.status_strip {
        if is_non_listable(target, &rule.gvr.group, &rule.gvr.resource) {
            errors.push(format!(
                "statusStrip `{}` is non-listable and cannot be snapshotted",
                rule.gvr
            ));
            continue;
        }
        let read_scope = target.granted_scope_for_gvr(&rule.gvr, &read_verbs, None);
        if read_scope.is_none() {
            errors.push(format!(
                "target ServiceAccount is not authorized to read statusStrip `{}`",
                rule.gvr
            ));
        }
        let write_scope = merge_optional_scopes(
            target.granted_scope_for_gvr(&rule.gvr, &status_write_verbs, Some("status")),
            target.granted_scope_for_gvr(&rule.gvr, &status_write_verbs, None),
        );
        if write_scope.is_none() {
            errors.push(format!(
                "target ServiceAccount is not authorized to write statusStrip `{}/status`",
                rule.gvr
            ));
        }
        if let (Some(rs), Some(ws)) = (read_scope, write_scope)
            && rs.intersect(&ws).is_none()
        {
            errors.push(format!(
                "target ServiceAccount read and `/status` write scopes for statusStrip `{}` do not overlap in any namespace",
                rule.gvr
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Namespace applicability scope for a GVR in [`DiscoveredFootprint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceScope {
    /// Accessible cluster-wide (`ClusterRoleBinding` or explicit unscoped grant).
    Cluster,
    /// Accessible only inside the named namespaces (`RoleBinding` grants).
    Namespaces(BTreeSet<String>),
}

impl ResourceScope {
    /// Constructs a [`ResourceScope`] from an RBAC/selector optional namespace.
    #[must_use]
    pub fn from_namespace(ns: Option<&str>) -> Self {
        match ns {
            Some(n) => Self::Namespaces(BTreeSet::from([n.to_string()])),
            None => Self::Cluster,
        }
    }

    /// Merges another RBAC/selector namespace grant into this scope.
    pub fn merge(&mut self, ns: Option<&str>) {
        match (self, ns) {
            (this @ Self::Namespaces(_), None) => *this = Self::Cluster,
            (Self::Namespaces(set), Some(n)) => {
                set.insert(n.to_string());
            }
            (Self::Cluster, _) => {}
        }
    }

    /// Unions `other` into `self`.
    pub fn union_with(&mut self, other: Self) {
        match other {
            Self::Cluster => *self = Self::Cluster,
            Self::Namespaces(ns_set) => {
                for n in ns_set {
                    self.merge(Some(&n));
                }
            }
        }
    }

    /// Intersects `self` with `other`, returning `None` when no namespaces overlap.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Cluster, rhs) => Some(rhs.clone()),
            (lhs, Self::Cluster) => Some(lhs.clone()),
            (Self::Namespaces(a), Self::Namespaces(b)) => {
                let common: BTreeSet<String> = a.intersection(b).cloned().collect();
                if common.is_empty() {
                    None
                } else {
                    Some(Self::Namespaces(common))
                }
            }
        }
    }

    /// Returns `true` if `obj_ns` falls within this scope (`None` requires `Cluster`).
    #[must_use]
    pub fn allows_namespace(&self, obj_ns: Option<&str>) -> bool {
        match self {
            Self::Cluster => true,
            Self::Namespaces(set) => obj_ns.is_some_and(|n| set.contains(n)),
        }
    }
}

fn merge_optional_scopes(
    a: Option<ResourceScope>,
    b: Option<ResourceScope>,
) -> Option<ResourceScope> {
    match (a, b) {
        (Some(mut lhs), Some(rhs)) => {
            lhs.union_with(rhs);
            Some(lhs)
        }
        (Some(s), None) | (None, Some(s)) => Some(s),
        (None, None) => None,
    }
}

fn insert_scope(
    scopes: &mut BTreeMap<GvrSelector, ResourceScope>,
    gvr: GvrSelector,
    grant_ns: Option<&str>,
) {
    match scopes.get_mut(&gvr) {
        Some(existing) => existing.merge(grant_ns),
        None => {
            scopes.insert(gvr, ResourceScope::from_namespace(grant_ns));
        }
    }
}

fn insert_resource_scope(
    scopes: &mut BTreeMap<GvrSelector, ResourceScope>,
    gvr: GvrSelector,
    scope: ResourceScope,
) {
    match scopes.get_mut(&gvr) {
        Some(existing) => existing.union_with(scope),
        None => {
            scopes.insert(gvr, scope);
        }
    }
}

/// Discovered input/output footprint for a target operator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredFootprint {
    /// Resources read/watched as inputs (`get`/`list`/`watch` + overrides).
    pub input_gvrs: BTreeSet<GvrSelector>,
    /// Resources potentially created/mutated (`create`/`update`/`patch`/`delete`/`deletecollection` + overrides).
    pub output_gvrs: BTreeSet<GvrSelector>,
    /// Resources whose `/status` subresource this controller writes.
    pub status_output_gvrs: BTreeSet<GvrSelector>,
    /// Namespace scopes for `input_gvrs`.
    pub input_scopes: BTreeMap<GvrSelector, ResourceScope>,
    /// Namespace scopes for `output_gvrs`.
    pub output_scopes: BTreeMap<GvrSelector, ResourceScope>,
    /// Namespace scopes for output GVRs on which the target holds `create` permission.
    pub creatable_output_scopes: BTreeMap<GvrSelector, ResourceScope>,
    /// Namespace scopes for `status_output_gvrs`.
    pub status_output_scopes: BTreeMap<GvrSelector, ResourceScope>,
    /// Field managers explicitly configured via `spec.discovery.fieldManagers`.
    pub explicit_field_managers: BTreeSet<String>,
    /// Confirmed field manager names (explicit `spec.discovery.fieldManagers` plus
    /// shadow-learned `status.observedFieldManagers`).
    pub confirmed_field_managers: BTreeSet<String>,
    /// Exact controller manager names used for Lease and quiescence attribution.
    pub target_managers: BTreeSet<String>,
    /// `true` if any RBAC rule carried a wildcard (`*`) that cannot be expanded offline.
    pub has_wildcard_rbac: bool,
    /// `true` if any non-builtin custom resource RBAC rule lacked both `served_versions` and an explicit spec version.
    pub has_unversioned_custom_resources: bool,
    /// Number of skipped wildcard RBAC entries.
    pub skipped_wildcard_rules: usize,
}

/// Returns `true` for reserved `cupeler` and Kubernetes control-plane/apiserver
/// `managedFields[].manager` identities that must never be learned or treated as
/// target-operator field ownership.
#[must_use]
pub fn is_reserved_system_manager(manager: &str) -> bool {
    let lower = manager.trim().to_ascii_lowercase();
    lower.is_empty()
        || matches!(
            lower.as_str(),
            "cupeler"
                | "cupeler-replay"
                | "kube-apiserver"
                | "apiserver"
                | "apiextensions-apiserver"
                | "kube-aggregator"
                | "rbac-bootstrap-controller"
                | "storage-version-gc"
                | "storage-version-migrator"
                | "crd-establishing-controller"
                | "kube-controller-manager"
                | "kube-scheduler"
                | "kubelet"
                | "cloud-controller-manager"
                | "before-first-apply"
        )
        || lower.starts_with("kube-apiserver-")
}

/// Returns `true` for generic controller runtime field manager names (such as
/// kubebuilder's `"manager"` or `"controller"`), excluding interactive/deploy
/// CLIs (`kubectl`, `kubectl-*`, `helm`). Used as a fallback on
/// `ChildOwnership::Strong` children when no shadow assay has confirmed a
/// manager yet.
#[must_use]
pub fn is_generic_controller_manager(manager: &str) -> bool {
    let lower = manager.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "manager"
            | "controller"
            | "controller-manager"
            | "operator"
            | "agent"
            | "webhook"
            | "default"
            | "go-http-client"
            | "okhttp"
            | "python-requests"
    )
}

/// Returns `true` for generic/shared field manager names (such as kubebuilder's
/// default `"manager"` or `kubectl`) that multiple unrelated controllers/tools
/// may reuse across a cluster and therefore must not be promoted into
/// `target_managers` without explicit `spec.discovery.fieldManagers` opt-in.
#[must_use]
pub fn is_generic_field_manager(manager: &str) -> bool {
    if is_generic_controller_manager(manager) {
        return true;
    }
    let lower = manager.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "kubectl" | "helm") || lower.starts_with("kubectl-")
}

impl DiscoveredFootprint {
    /// Records confirmed SSA/REST field manager names (from shadow runs or spec),
    /// skipping reserved control-plane managers and excluding generic shared defaults
    /// (such as `"manager"`) from `target_managers`.
    pub fn add_confirmed_managers<I, S>(&mut self, managers: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for mgr in managers {
            let m = mgr.as_ref();
            if m.is_empty() || is_reserved_system_manager(m) {
                continue;
            }
            self.confirmed_field_managers.insert(m.to_string());
            if !is_generic_field_manager(m) {
                self.target_managers.insert(m.to_string());
            }
        }
    }

    /// Returns `true` if any field manager has been confirmed via explicit
    /// configuration (`spec.discovery.fieldManagers`) or shadow observation.
    #[must_use]
    pub fn has_confirmed_managers(&self) -> bool {
        !self.confirmed_field_managers.is_empty() || !self.explicit_field_managers.is_empty()
    }

    /// Returns `true` if `manager` is confirmed via explicit configuration or
    /// shadow observation.
    #[must_use]
    pub fn is_confirmed_manager(&self, manager: &str) -> bool {
        self.confirmed_field_managers.contains(manager)
            || self.explicit_field_managers.contains(manager)
    }

    /// Returns confirmed generic manager names (such as kubebuilder's `"manager"`)
    /// learned from shadow observation without explicit `spec.discovery.fieldManagers`
    /// opt-in. Used for scoped quiescence/write-war attribution on strongly-owned
    /// children and status-output resources.
    #[must_use]
    pub fn scoped_generic_confirmed_managers(&self) -> BTreeSet<String> {
        self.confirmed_field_managers
            .iter()
            .filter(|m| is_generic_field_manager(m) && !self.explicit_field_managers.contains(*m))
            .cloned()
            .collect()
    }

    /// Returns `true` if `manager` can safely be used for pre-seed co-managed
    /// field stripping across cluster objects (`explicit_field_managers` always
    /// qualify, reserved system managers and generic shared defaults like
    /// `"manager"` never qualify from shadow inference alone, and otherwise
    /// `confirmed` or fallback `target_managers` must match).
    #[must_use]
    pub fn matches_unambiguous_comanaged_manager(&self, manager: &str) -> bool {
        if is_reserved_system_manager(manager) {
            return false;
        }
        if self.explicit_field_managers.contains(manager) {
            return true;
        }
        if is_generic_field_manager(manager) {
            return false;
        }
        if self.has_confirmed_managers() {
            self.confirmed_field_managers.contains(manager)
        } else {
            self.target_managers.contains(manager)
        }
    }

    fn check_scope(
        scopes: &BTreeMap<GvrSelector, ResourceScope>,
        fallback: &BTreeSet<GvrSelector>,
        key: &cupeler_types::ObjectKey,
    ) -> bool {
        if !scopes.is_empty() {
            scopes
                .get(&key.gvr)
                .is_some_and(|sc| sc.allows_namespace(key.namespace.as_deref()))
        } else {
            fallback.contains(&key.gvr)
        }
    }

    /// Returns `true` if `key` is within the controller's read/input scope.
    #[must_use]
    pub fn allows_input(&self, key: &cupeler_types::ObjectKey) -> bool {
        Self::check_scope(&self.input_scopes, &self.input_gvrs, key)
    }

    /// Returns `true` if `key` is within the controller's write/output scope.
    #[must_use]
    pub fn allows_output(&self, key: &cupeler_types::ObjectKey) -> bool {
        Self::check_scope(&self.output_scopes, &self.output_gvrs, key)
    }

    /// Returns `true` if the target controller holds `create` permission for `key` within its namespace scope.
    #[must_use]
    pub fn allows_create(&self, key: &cupeler_types::ObjectKey) -> bool {
        if !self.creatable_output_scopes.is_empty() || !self.output_scopes.is_empty() {
            self.creatable_output_scopes
                .get(&key.gvr)
                .is_some_and(|sc| sc.allows_namespace(key.namespace.as_deref()))
        } else {
            self.output_gvrs.contains(&key.gvr)
        }
    }

    /// Returns `true` if `key` is within the controller's `/status` write scope.
    #[must_use]
    pub fn allows_status_output(&self, key: &cupeler_types::ObjectKey) -> bool {
        Self::check_scope(&self.status_output_scopes, &self.status_output_gvrs, key)
    }

    /// Returns `true` if `key` falls inside any discovered input, output, or status scope.
    #[must_use]
    pub fn allows_any(&self, key: &cupeler_types::ObjectKey) -> bool {
        self.allows_input(key) || self.allows_output(key) || self.allows_status_output(key)
    }

    /// Collects the `metadata.uid` values of all objects in `prod` within this
    /// footprint's input scope.
    #[must_use]
    pub fn collect_input_uids(&self, prod: &crate::snapshot::ClusterSnapshot) -> BTreeSet<String> {
        prod.objects
            .values()
            .filter(|obj| self.allows_input(&obj.key))
            .filter_map(|obj| obj.uid().map(ToString::to_string))
            .collect()
    }
}

/// Canonical built-in Kubernetes API groups paired with `(default_version, omit_group_prefix_in_storage)`.
///
/// Shared by RBAC discovery and the `kine` storage-key seeder so built-in group
/// coverage (including `storagemigration.k8s.io`) never drifts between crates.
const BUILTIN_K8S_GROUPS: &[(&str, Option<&str>, bool)] = &[
    ("", Some("v1"), true),
    ("admissionregistration.k8s.io", Some("v1"), true),
    ("apiextensions.k8s.io", Some("v1"), false),
    ("apiregistration.k8s.io", Some("v1"), false),
    ("apps", Some("v1"), true),
    ("authentication.k8s.io", Some("v1"), true),
    ("authorization.k8s.io", Some("v1"), true),
    ("autoscaling", Some("v1"), true),
    ("batch", Some("v1"), true),
    ("certificates.k8s.io", Some("v1"), true),
    ("coordination.k8s.io", Some("v1"), true),
    ("discovery.k8s.io", Some("v1"), true),
    ("events.k8s.io", Some("v1"), true),
    ("extensions", None, true),
    ("flowcontrol.apiserver.k8s.io", Some("v1"), true),
    ("internal.apiserver.k8s.io", Some("v1alpha1"), true),
    ("networking.k8s.io", Some("v1"), true),
    ("node.k8s.io", Some("v1"), true),
    ("policy", Some("v1"), true),
    ("rbac.authorization.k8s.io", Some("v1"), true),
    ("resource.k8s.io", Some("v1beta1"), true),
    ("scheduling.k8s.io", Some("v1"), true),
    ("storage.k8s.io", Some("v1"), true),
    ("storagemigration.k8s.io", Some("v1alpha1"), true),
];

/// Returns the default API version for a built-in Kubernetes API group, or
/// `None` for custom/non-built-in groups.
#[must_use]
pub fn builtin_group_default_version(group: &str) -> Option<&'static str> {
    BUILTIN_K8S_GROUPS
        .iter()
        .find_map(|(g, ver, _)| (*g == group).then_some(*ver).flatten())
}

/// Returns `true` for built-in Kubernetes API groups stored by `kube-apiserver`
/// under `/registry/<resource>/...` (or `SpecialDefaultResourcePrefixes`)
/// without a `<group>/` segment.
#[must_use]
pub fn is_builtin_storage_group_without_prefix(group: &str) -> bool {
    BUILTIN_K8S_GROUPS
        .iter()
        .any(|(g, _, omit)| *g == group && *omit)
}

/// Returns `true` for standard Kubernetes API resources/subresources that do
/// not support `list` (e.g., review APIs and `bindings`).
#[must_use]
pub fn is_builtin_non_listable_resource(group: &str, resource: &str) -> bool {
    matches!(
        (group, resource),
        ("", "bindings")
            | (
                "authentication.k8s.io",
                "tokenreviews" | "selfsubjectreviews"
            )
            | (
                "authorization.k8s.io",
                "subjectaccessreviews"
                    | "selfsubjectaccessreviews"
                    | "selfsubjectrulesreviews"
                    | "localsubjectaccessreviews"
            )
            | ("policy", "evictions")
            | ("autoscaling", "scales")
    )
}

fn is_non_listable(target: &ControllerTargetInfo, group: &str, resource: &str) -> bool {
    is_builtin_non_listable_resource(group, resource)
        || target
            .non_listable_resources
            .contains(&(group.to_string(), resource.to_string()))
}

fn resolve_versions(
    group: &str,
    resource: &str,
    served_versions: &BTreeMap<(String, String), String>,
    spec: &CupelSpec,
) -> Option<Vec<String>> {
    if let Some(preferred) = served_versions.get(&(group.to_string(), resource.to_string())) {
        return Some(vec![preferred.clone()]);
    }
    let spec_versions: BTreeSet<String> = spec
        .discovery
        .extra_input_gvrs
        .iter()
        .chain(&spec.discovery.extra_output_gvrs)
        .chain(spec.discovery.extra_child_selectors.iter().map(|s| &s.gvr))
        .chain(spec.discovery.recovery_evidence.iter().map(|s| &s.gvr))
        .chain(spec.status_strip.iter().map(|r| &r.gvr))
        .chain(spec.replay_external_status.rules.iter().map(|r| &r.gvr))
        .chain(spec.diff.ignore_paths.iter().filter_map(|r| r.gvr.as_ref()))
        .filter(|g| g.group == group && g.resource == resource && !g.version.is_empty())
        .map(|g| g.version.clone())
        .collect();
    if !spec_versions.is_empty() {
        return Some(spec_versions.into_iter().collect());
    }
    builtin_group_default_version(group).map(|v| vec![v.to_string()])
}

fn has_read_verb(verbs: &[String]) -> bool {
    verbs
        .iter()
        .any(|v| matches!(v.as_str(), "get" | "list" | "watch" | "*"))
}

fn has_write_verb(verbs: &[String]) -> bool {
    verbs.iter().any(|v| {
        matches!(
            v.as_str(),
            "create" | "update" | "patch" | "delete" | "deletecollection" | "*"
        )
    })
}

fn has_create_verb(verbs: &[String]) -> bool {
    verbs.iter().any(|v| matches!(v.as_str(), "create" | "*"))
}

/// Discovers input GVRs, output GVRs, `/status` outputs, namespace scopes, and
/// field managers from RBAC rules, API discovery `served_versions`, and `spec`.
#[must_use]
pub fn discover_footprint(target: &ControllerTargetInfo, spec: &CupelSpec) -> DiscoveredFootprint {
    let policy = &spec.discovery;
    let mut fp = DiscoveredFootprint::default();

    for mgr in &policy.field_managers {
        if !mgr.is_empty() && !is_reserved_system_manager(mgr) {
            fp.explicit_field_managers.insert(mgr.clone());
            fp.confirmed_field_managers.insert(mgr.clone());
            // Explicit user-configured fieldManagers participate in quiescence
            // and lease attribution even when named generically (e.g. "manager").
            fp.target_managers.insert(mgr.clone());
        }
    }
    let mut insert_inferred_manager = |candidate: &str| {
        if !candidate.is_empty()
            && !is_reserved_system_manager(candidate)
            && !is_generic_field_manager(candidate)
        {
            fp.target_managers.insert(candidate.to_string());
        }
    };
    insert_inferred_manager(&target.deployment_name);
    insert_inferred_manager(&target.service_account);
    insert_inferred_manager(&target.container_name);
    for name in &policy.controller_names {
        insert_inferred_manager(name);
    }

    if policy.auto_rbac {
        for rule in &target.rbac_rules {
            if !rule.resource_names.is_empty() {
                continue;
            }
            let is_read = has_read_verb(&rule.verbs);
            let is_write = has_write_verb(&rule.verbs);
            if !is_read && !is_write {
                continue;
            }
            let is_create = has_create_verb(&rule.verbs);
            for group in &rule.api_groups {
                if group == "*" {
                    fp.has_wildcard_rbac = true;
                    fp.skipped_wildcard_rules += 1;
                    continue;
                }
                for res in &rule.resources {
                    if res == "*" || res == "*/status" {
                        fp.has_wildcard_rbac = true;
                        fp.skipped_wildcard_rules += 1;
                        continue;
                    }
                    if let Some(base) = res.strip_suffix("/status") {
                        if is_write
                            && !is_noise_resource(group, base)
                            && !is_non_listable(target, group, base)
                        {
                            match resolve_versions(group, base, &target.served_versions, spec) {
                                Some(versions) => {
                                    let write_scope =
                                        ResourceScope::from_namespace(rule.namespace.as_deref());
                                    for ver in versions {
                                        let gvr = GvrSelector::new(group, ver, base);
                                        if let Some(common) = target
                                            .granted_scope_for_gvr(
                                                &gvr,
                                                &["get", "list", "watch"],
                                                None,
                                            )
                                            .and_then(|rs| rs.intersect(&write_scope))
                                        {
                                            fp.status_output_gvrs.insert(gvr.clone());
                                            insert_resource_scope(
                                                &mut fp.status_output_scopes,
                                                gvr,
                                                common,
                                            );
                                        }
                                    }
                                }
                                None => fp.has_unversioned_custom_resources = true,
                            }
                        }
                        continue;
                    }
                    if res.contains('/')
                        || is_noise_resource(group, res)
                        || is_non_listable(target, group, res)
                    {
                        continue;
                    }
                    match resolve_versions(group, res, &target.served_versions, spec) {
                        Some(versions) => {
                            for ver in versions {
                                let gvr = GvrSelector::new(group, ver, res);
                                if is_read {
                                    fp.input_gvrs.insert(gvr.clone());
                                    insert_scope(
                                        &mut fp.input_scopes,
                                        gvr.clone(),
                                        rule.namespace.as_deref(),
                                    );
                                }
                                if is_write {
                                    fp.output_gvrs.insert(gvr.clone());
                                    insert_scope(
                                        &mut fp.output_scopes,
                                        gvr.clone(),
                                        rule.namespace.as_deref(),
                                    );
                                }
                                if is_create {
                                    insert_scope(
                                        &mut fp.creatable_output_scopes,
                                        gvr,
                                        rule.namespace.as_deref(),
                                    );
                                }
                            }
                        }
                        None => fp.has_unversioned_custom_resources = true,
                    }
                }
            }
        }
    }

    for gvr in &policy.extra_input_gvrs {
        fp.input_gvrs.insert(gvr.clone());
        let scope = target
            .granted_scope_for_gvr(gvr, &["get", "list", "watch"], None)
            .unwrap_or(ResourceScope::Cluster);
        insert_resource_scope(&mut fp.input_scopes, gvr.clone(), scope);
    }
    for gvr in &policy.extra_output_gvrs {
        fp.output_gvrs.insert(gvr.clone());
        let scope = target
            .granted_scope_for_gvr(
                gvr,
                &["create", "update", "patch", "delete", "deletecollection"],
                None,
            )
            .unwrap_or(ResourceScope::Cluster);
        insert_resource_scope(&mut fp.output_scopes, gvr.clone(), scope);
        if let Some(create_scope) = target.granted_scope_for_gvr(gvr, &["create"], None) {
            insert_resource_scope(&mut fp.creatable_output_scopes, gvr.clone(), create_scope);
        }
    }
    for sel in &policy.extra_child_selectors {
        fp.output_gvrs.insert(sel.gvr.clone());
        insert_scope(
            &mut fp.output_scopes,
            sel.gvr.clone(),
            sel.namespace.as_deref(),
        );
    }
    for sel in &policy.recovery_evidence {
        fp.input_gvrs.insert(sel.gvr.clone());
        fp.output_gvrs.insert(sel.gvr.clone());
        insert_scope(
            &mut fp.input_scopes,
            sel.gvr.clone(),
            sel.namespace.as_deref(),
        );
        insert_scope(
            &mut fp.output_scopes,
            sel.gvr.clone(),
            sel.namespace.as_deref(),
        );
    }
    for rule in &spec.status_strip {
        let read_scope = target.granted_scope_for_gvr(&rule.gvr, &["get", "list", "watch"], None);
        let write_scope = merge_optional_scopes(
            target.granted_scope_for_gvr(&rule.gvr, &["update", "patch"], Some("status")),
            target.granted_scope_for_gvr(&rule.gvr, &["update", "patch"], None),
        );
        match (&read_scope, &write_scope) {
            (Some(rs), Some(ws)) => {
                if let Some(common) = rs.intersect(ws) {
                    fp.status_output_gvrs.insert(rule.gvr.clone());
                    insert_resource_scope(&mut fp.status_output_scopes, rule.gvr.clone(), common);
                }
                fp.input_gvrs.insert(rule.gvr.clone());
                insert_resource_scope(&mut fp.input_scopes, rule.gvr.clone(), rs.clone());
            }
            (Some(rs), None) => {
                fp.input_gvrs.insert(rule.gvr.clone());
                insert_resource_scope(&mut fp.input_scopes, rule.gvr.clone(), rs.clone());
            }
            (None, Some(_)) => {
                // Without read permission on the resource, status stripping is
                // out of scope (and rejected by `validate_discovery_rbac`).
            }
            (None, None) if target.rbac_rules.is_empty() => {
                fp.status_output_gvrs.insert(rule.gvr.clone());
                insert_resource_scope(
                    &mut fp.status_output_scopes,
                    rule.gvr.clone(),
                    ResourceScope::Cluster,
                );
                fp.input_gvrs.insert(rule.gvr.clone());
                insert_resource_scope(
                    &mut fp.input_scopes,
                    rule.gvr.clone(),
                    ResourceScope::Cluster,
                );
            }
            (None, None) => {}
        }
    }

    fp
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{ChildSelector, CupelSpec, DiscoveryPolicy, ObjectKey, TargetRef};

    fn test_spec(policy: DiscoveryPolicy) -> CupelSpec {
        CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "minkgw-controller".into(),
                namespace: None,
            },
            mode: AssayMode::Audit,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: policy,
            status_strip: Vec::new(),
            replay_external_status: Default::default(),
            pod_overrides: Default::default(),
            diff: Default::default(),
            sandbox: Default::default(),
            remediation: Default::default(),
        }
    }

    #[test]
    fn discovers_inputs_outputs_status_and_field_managers_from_rbac() {
        let tcp_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");

        let target = ControllerTargetInfo {
            deployment_name: "minkgw-controller".into(),
            namespace: "minkgw-system".into(),
            service_account: "minkgw-sa".into(),
            container_name: "manager".into(),
            image: "ghcr.io/minkgw/controller:v0.7.0".into(),
            args: vec!["--leader-elect=true".into()],
            served_versions: BTreeMap::from([
                (
                    ("gateway.networking.k8s.io".into(), "gateways".into()),
                    "v1beta1".into(),
                ),
                (
                    ("gateway.networking.k8s.io".into(), "tcproutes".into()),
                    "v1".into(),
                ),
            ]),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["gateways".into(), "tcproutes".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes/status".into()],
                    verbs: vec!["patch".into(), "update".into()],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["services".into(), "events".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "patch".into(),
                        "deletecollection".into(),
                    ],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["coordination.k8s.io".into()],
                    resources: vec!["leases".into()],
                    verbs: vec!["get".into(), "create".into(), "update".into()],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["configmaps".into()],
                    verbs: vec!["get".into()],
                    namespace: None,
                    resource_names: vec!["only-one".into()],
                },
            ],
            ..Default::default()
        };

        let policy = DiscoveryPolicy {
            extra_input_gvrs: vec![GvrSelector::core("v1", "configmaps")],
            extra_output_gvrs: vec![GvrSelector::new("apps", "v1", "deployments")],
            field_managers: vec!["explicit-mgr".into()],
            ..DiscoveryPolicy::default()
        };

        let fp = discover_footprint(&target, &test_spec(policy));
        assert!(fp.input_gvrs.contains(&tcp_gvr));
        assert!(fp.input_gvrs.contains(&GvrSelector::new(
            "gateway.networking.k8s.io",
            "v1beta1",
            "gateways"
        )));
        assert!(
            fp.input_gvrs
                .contains(&GvrSelector::core("v1", "configmaps"))
        );
        assert!(
            fp.output_gvrs
                .contains(&GvrSelector::core("v1", "services"))
        );
        assert!(
            fp.output_gvrs
                .contains(&GvrSelector::new("apps", "v1", "deployments"))
        );
        assert!(fp.status_output_gvrs.contains(&tcp_gvr));
        assert!(!fp.input_gvrs.contains(&GvrSelector::core("v1", "events")));
        assert!(
            !fp.output_gvrs
                .contains(&GvrSelector::new("coordination.k8s.io", "v1", "leases"))
        );
        assert_eq!(
            fp.explicit_field_managers,
            BTreeSet::from(["explicit-mgr".to_string()])
        );
        assert!(fp.target_managers.contains("minkgw-controller"));
        assert!(!fp.target_managers.contains("manager"));
        assert!(!fp.target_managers.contains("minkgw-controller-ssa"));
        assert!(!fp.has_wildcard_rbac);
        assert!(!fp.has_unversioned_custom_resources);
    }

    #[test]
    fn wildcard_rbac_is_flagged_and_cross_namespace_selectors_rejected() {
        let target = ControllerTargetInfo {
            deployment_name: "op".into(),
            namespace: "tenant".into(),
            service_account: "sa".into(),
            container_name: "op".into(),
            image: "op:latest".into(),
            args: vec![],
            served_versions: BTreeMap::new(),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["*".into()],
                    resources: vec!["*".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    namespace: Some("tenant".into()),
                    resource_names: Vec::new(),
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["secrets".into()],
                    verbs: vec!["get".into(), "list".into(), "delete".into()],
                    namespace: Some("tenant".into()),
                    resource_names: Vec::new(),
                },
            ],
            ..Default::default()
        };

        let fp = discover_footprint(&target, &test_spec(DiscoveryPolicy::default()));
        assert!(fp.has_wildcard_rbac);
        assert_eq!(fp.skipped_wildcard_rules, 1);

        let malicious = CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "op".into(),
                namespace: None,
            },
            mode: AssayMode::Remediate,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: DiscoveryPolicy {
                extra_child_selectors: vec![ChildSelector {
                    gvr: GvrSelector::core("v1", "secrets"),
                    match_labels: BTreeMap::new(),
                    namespace: Some("kube-system".into()),
                }],
                ..Default::default()
            },
            status_strip: Vec::new(),
            replay_external_status: Default::default(),
            pod_overrides: Default::default(),
            diff: Default::default(),
            sandbox: Default::default(),
            remediation: Default::default(),
        };
        assert!(validate_discovery_rbac(&target, &malicious).is_err());

        let allowed = CupelSpec {
            discovery: DiscoveryPolicy {
                extra_child_selectors: vec![ChildSelector {
                    gvr: GvrSelector::core("v1", "secrets"),
                    match_labels: BTreeMap::new(),
                    namespace: Some("tenant".into()),
                }],
                ..Default::default()
            },
            ..malicious
        };
        assert!(validate_discovery_rbac(&target, &allowed).is_ok());
    }

    #[test]
    fn auto_rbac_disabled_uses_only_explicit_overrides() {
        let target = ControllerTargetInfo {
            deployment_name: "op".into(),
            namespace: "ns".into(),
            service_account: "sa".into(),
            container_name: "op".into(),
            image: "op:latest".into(),
            args: vec![],
            served_versions: BTreeMap::new(),
            rbac_rules: vec![RbacRule {
                api_groups: vec!["".into()],
                resources: vec!["secrets".into()],
                verbs: vec!["get".into(), "create".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let policy = DiscoveryPolicy {
            auto_rbac: false,
            extra_input_gvrs: vec![GvrSelector::core("v1", "services")],
            ..DiscoveryPolicy::default()
        };
        let fp = discover_footprint(&target, &test_spec(policy));
        assert_eq!(fp.input_gvrs.len(), 1);
        assert!(fp.output_gvrs.is_empty());
    }

    #[test]
    fn namespaced_rbac_scopes_inputs_and_flags_unversioned_custom_resources() {
        let secret_gvr = GvrSelector::core("v1", "secrets");
        let target = ControllerTargetInfo {
            deployment_name: "op".into(),
            namespace: "apps-system".into(),
            service_account: "sa".into(),
            container_name: "op".into(),
            image: "op:latest".into(),
            args: vec![],
            served_versions: BTreeMap::new(),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["secrets".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    namespace: Some("apps-system".into()),
                    resource_names: Vec::new(),
                },
                RbacRule {
                    api_groups: vec!["custom.example.io".into()],
                    resources: vec!["widgets".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    namespace: None,
                    resource_names: Vec::new(),
                },
            ],
            ..Default::default()
        };

        let fp = discover_footprint(&target, &test_spec(DiscoveryPolicy::default()));
        assert_eq!(
            fp.input_scopes.get(&secret_gvr),
            Some(&ResourceScope::Namespaces(BTreeSet::from([
                "apps-system".to_string()
            ])))
        );
        assert!(fp.allows_input(&ObjectKey::namespaced(
            secret_gvr.clone(),
            "apps-system",
            "app-secret"
        )));
        assert!(!fp.allows_input(&ObjectKey::namespaced(
            secret_gvr,
            "kube-system",
            "cluster-secret"
        )));
        // Unknown custom CRD without served_versions or explicit spec entry is flagged instead of guessing "v1".
        assert!(fp.has_unversioned_custom_resources);
        assert!(
            !fp.input_gvrs
                .contains(&GvrSelector::new("custom.example.io", "v1", "widgets"))
        );
    }

    #[test]
    fn kubebuilder_metrics_auth_and_builtin_groups_resolve_without_false_unversioned_crd() {
        let target = ControllerTargetInfo {
            deployment_name: "myapp-controller-manager".into(),
            namespace: "myapp-system".into(),
            service_account: "myapp-controller-manager".into(),
            container_name: "manager".into(),
            image: "myapp:v1".into(),
            rbac_rules: vec![
                // Standard kubebuilder metrics-auth rules (create-only review APIs).
                RbacRule {
                    api_groups: vec!["authentication.k8s.io".into()],
                    resources: vec!["tokenreviews".into()],
                    verbs: vec!["create".into()],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["authorization.k8s.io".into()],
                    resources: vec!["subjectaccessreviews".into()],
                    verbs: vec!["create".into()],
                    ..Default::default()
                },
                // Additional built-in groups (scheduling, node, certificates) with empty served_versions.
                RbacRule {
                    api_groups: vec!["scheduling.k8s.io".into()],
                    resources: vec!["priorityclasses".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["node.k8s.io".into()],
                    resources: vec!["runtimeclasses".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["certificates.k8s.io".into()],
                    resources: vec!["certificatesigningrequests".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let spec = test_spec(DiscoveryPolicy::default());
        let fp = discover_footprint(&target, &spec);
        assert!(!fp.has_unversioned_custom_resources);
        assert!(fp.input_gvrs.contains(&GvrSelector::new(
            "scheduling.k8s.io",
            "v1",
            "priorityclasses"
        )));
        assert!(
            fp.input_gvrs
                .contains(&GvrSelector::new("node.k8s.io", "v1", "runtimeclasses"))
        );
        assert!(fp.input_gvrs.contains(&GvrSelector::new(
            "certificates.k8s.io",
            "v1",
            "certificatesigningrequests"
        )));
        assert!(
            !fp.output_gvrs
                .iter()
                .any(|g| g.resource == "tokenreviews" || g.resource == "subjectaccessreviews")
        );
        assert!(
            !fp.creatable_output_scopes
                .keys()
                .any(|g| g.resource == "tokenreviews" || g.resource == "subjectaccessreviews")
        );
    }

    #[test]
    fn non_listable_custom_resource_is_skipped_and_rejected_in_explicit_policy() {
        let mut target = ControllerTargetInfo {
            deployment_name: "op".into(),
            namespace: "apps".into(),
            service_account: "sa".into(),
            rbac_rules: vec![RbacRule {
                api_groups: vec!["custom.example.io".into()],
                resources: vec!["execrequests".into()],
                verbs: vec!["create".into()],
                ..Default::default()
            }],
            non_listable_resources: BTreeSet::from([(
                "custom.example.io".into(),
                "execrequests".into(),
            )]),
            ..Default::default()
        };

        let fp = discover_footprint(&target, &test_spec(DiscoveryPolicy::default()));
        assert!(!fp.has_unversioned_custom_resources);
        assert!(fp.output_gvrs.is_empty());

        target.rbac_rules.push(RbacRule {
            api_groups: vec!["authentication.k8s.io".into()],
            resources: vec!["tokenreviews".into()],
            verbs: vec!["create".into()],
            ..Default::default()
        });
        let explicit_non_listable = test_spec(DiscoveryPolicy {
            extra_output_gvrs: vec![GvrSelector::new(
                "authentication.k8s.io",
                "v1",
                "tokenreviews",
            )],
            ..DiscoveryPolicy::default()
        });
        let errs = validate_discovery_rbac(&target, &explicit_non_listable)
            .expect_err("non-listable extraOutputGvr must be rejected");
        assert!(errs.iter().any(|e| e.contains("non-listable")));
    }

    #[test]
    fn reserved_and_generic_managers_are_never_treated_as_unambiguous_target_identity() {
        assert!(is_reserved_system_manager("kubelet"));
        assert!(is_reserved_system_manager("kube-apiserver"));
        assert!(is_reserved_system_manager("kube-apiserver-123"));
        assert!(is_reserved_system_manager("kube-controller-manager"));
        assert!(is_reserved_system_manager("kube-scheduler"));
        assert!(is_reserved_system_manager("cupeler"));
        assert!(is_reserved_system_manager("cupeler-replay"));
        assert!(is_reserved_system_manager("before-first-apply"));
        assert!(is_generic_field_manager("manager"));
        assert!(is_generic_field_manager("helm"));
        assert!(is_generic_field_manager("kubectl-client-side-apply"));

        let target = ControllerTargetInfo {
            deployment_name: "manager".into(),
            namespace: "apps".into(),
            service_account: "manager".into(),
            container_name: "manager".into(),
            ..Default::default()
        };
        let mut fp = discover_footprint(&target, &test_spec(DiscoveryPolicy::default()));
        assert!(fp.target_managers.is_empty());

        fp.add_confirmed_managers([
            "kubelet",
            "kube-apiserver",
            "before-first-apply",
            "manager",
            "myapp-reconciler",
        ]);
        assert!(!fp.confirmed_field_managers.contains("kubelet"));
        assert!(!fp.confirmed_field_managers.contains("kube-apiserver"));
        assert!(!fp.confirmed_field_managers.contains("before-first-apply"));
        assert!(fp.confirmed_field_managers.contains("manager"));
        assert_eq!(
            fp.scoped_generic_confirmed_managers(),
            BTreeSet::from(["manager".to_string()])
        );
        assert!(fp.confirmed_field_managers.contains("myapp-reconciler"));
        assert!(!fp.matches_unambiguous_comanaged_manager("manager"));
        assert!(!fp.matches_unambiguous_comanaged_manager("kubelet"));
        assert!(fp.matches_unambiguous_comanaged_manager("myapp-reconciler"));

        let explicit_fp = discover_footprint(
            &target,
            &test_spec(DiscoveryPolicy {
                field_managers: vec!["manager".into()],
                ..Default::default()
            }),
        );
        assert!(explicit_fp.matches_unambiguous_comanaged_manager("manager"));
        assert!(explicit_fp.target_managers.contains("manager"));
    }

    #[test]
    fn manual_patch_only_extra_output_and_child_selector_never_infer_create() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let sec_gvr = GvrSelector::core("v1", "secrets");
        let target = ControllerTargetInfo {
            deployment_name: "patch-op".into(),
            namespace: "apps".into(),
            service_account: "patch-sa".into(),
            container_name: "op".into(),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["configmaps".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into(), "patch".into()],
                    namespace: Some("apps".into()),
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["secrets".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into(), "delete".into()],
                    namespace: Some("apps".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let spec = test_spec(DiscoveryPolicy {
            auto_rbac: false,
            extra_output_gvrs: vec![cm_gvr.clone()],
            extra_child_selectors: vec![ChildSelector {
                gvr: sec_gvr.clone(),
                match_labels: BTreeMap::from([("owned-by".into(), "patch-op".into())]),
                namespace: Some("apps".into()),
            }],
            ..DiscoveryPolicy::default()
        });
        assert!(validate_discovery_rbac(&target, &spec).is_ok());

        let fp = discover_footprint(&target, &spec);
        let cm_key = ObjectKey::namespaced(cm_gvr, "apps", "shared-cm");
        let sec_key = ObjectKey::namespaced(sec_gvr, "apps", "unlabeled-tls");
        assert!(fp.allows_output(&cm_key));
        assert!(!fp.allows_create(&cm_key));
        assert!(fp.allows_output(&sec_key));
        assert!(!fp.allows_create(&sec_key));
    }

    #[test]
    fn status_strip_registers_scoped_footprint_and_non_crud_rbac_skips_unversioned_flag() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let target = ControllerTargetInfo {
            deployment_name: "gw-op".into(),
            namespace: "apps".into(),
            service_account: "gw-sa".into(),
            container_name: "op".into(),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    namespace: None,
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes/status".into()],
                    verbs: vec!["patch".into()],
                    namespace: Some("apps".into()),
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["cert-manager.io".into()],
                    resources: vec!["signers".into()],
                    verbs: vec!["approve".into()],
                    namespace: None,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let mut auto_spec = test_spec(DiscoveryPolicy::default());
        auto_spec.status_strip = vec![cupeler_types::StatusStripRule::whole_status(
            route_gvr.clone(),
        )];
        assert!(validate_discovery_rbac(&target, &auto_spec).is_ok());
        let auto_fp = discover_footprint(&target, &auto_spec);
        assert!(
            !auto_fp.has_unversioned_custom_resources,
            "non-CRUD approve verb must not flag unversioned CRD"
        );
        let in_ns = ObjectKey::namespaced(route_gvr.clone(), "apps", "r1");
        let other_ns = ObjectKey::namespaced(route_gvr.clone(), "other", "r2");
        assert!(auto_fp.allows_status_output(&in_ns));
        assert!(!auto_fp.allows_status_output(&other_ns));
        assert!(target.can_strip_status(&in_ns));
        assert!(!target.can_strip_status(&other_ns));

        // Under autoRbac: false, spec.statusStrip still populates allows_any / allows_status_output.
        let mut manual_spec = test_spec(DiscoveryPolicy {
            auto_rbac: false,
            ..DiscoveryPolicy::default()
        });
        manual_spec.status_strip = vec![cupeler_types::StatusStripRule::whole_status(route_gvr)];
        let manual_fp = discover_footprint(&target, &manual_spec);
        assert!(manual_fp.allows_any(&in_ns));
        assert!(manual_fp.allows_status_output(&in_ns));
        assert!(!manual_fp.allows_status_output(&other_ns));

        // Unauthorized statusStrip GVR fails validate_discovery_rbac.
        let mut bad_spec = manual_spec;
        bad_spec
            .status_strip
            .push(cupeler_types::StatusStripRule::whole_status(
                GvrSelector::new("example.io", "v1", "widgets"),
            ));
        let errs = validate_discovery_rbac(&target, &bad_spec)
            .expect_err("unauthorized statusStrip must be rejected");
        assert!(errs.iter().any(|e| e.contains("statusStrip")));
    }

    #[test]
    fn deletecollection_does_not_authorize_named_delete_or_remediate_selector() {
        let svc_gvr = GvrSelector::core("v1", "services");
        let svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "leaked");
        let target = ControllerTargetInfo {
            deployment_name: "op".into(),
            namespace: "apps".into(),
            service_account: "op-sa".into(),
            rbac_rules: vec![RbacRule {
                api_groups: vec!["".into()],
                resources: vec!["services".into()],
                verbs: vec![
                    "get".into(),
                    "list".into(),
                    "watch".into(),
                    "create".into(),
                    "deletecollection".into(),
                ],
                namespace: Some("apps".into()),
                ..Default::default()
            }],
            ..Default::default()
        };

        // Named DELETE requires `delete`, never `deletecollection`.
        assert!(!target.can_delete_object(&svc_key));

        let mut spec = test_spec(DiscoveryPolicy {
            extra_child_selectors: vec![ChildSelector {
                gvr: svc_gvr,
                namespace: Some("apps".into()),
                match_labels: BTreeMap::new(),
            }],
            ..DiscoveryPolicy::default()
        });
        spec.mode = AssayMode::Remediate;
        let errs = validate_discovery_rbac(&target, &spec)
            .expect_err("deletecollection alone must fail Remediate selector validation");
        assert!(errs.iter().any(|e| e.contains("extraChildSelector")));
    }

    #[test]
    fn can_strip_status_requires_named_get_and_allows_patch_only_status() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let key = ObjectKey::namespaced(route_gvr, "apps", "r1");
        let list_watch_only = ControllerTargetInfo {
            deployment_name: "op".into(),
            namespace: "apps".into(),
            service_account: "op-sa".into(),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes".into()],
                    verbs: vec!["list".into(), "watch".into()],
                    namespace: Some("apps".into()),
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes/status".into()],
                    verbs: vec!["patch".into()],
                    namespace: Some("apps".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert!(
            !list_watch_only.can_strip_status(&key),
            "list/watch without named get must not pass can_strip_status"
        );

        let mut get_and_patch = list_watch_only;
        get_and_patch.rbac_rules[0].verbs.push("get".into());
        assert!(
            get_and_patch.can_strip_status(&key),
            "named get + patch-only on status subresource must pass can_strip_status"
        );
    }

    #[test]
    fn status_strip_intersects_read_and_status_write_scopes_across_namespaces() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let target_disjoint = ControllerTargetInfo {
            deployment_name: "gw-op".into(),
            namespace: "ns-a".into(),
            service_account: "gw-sa".into(),
            container_name: "op".into(),
            served_versions: BTreeMap::from([(
                ("gateway.networking.k8s.io".into(), "tcproutes".into()),
                "v1".into(),
            )]),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    namespace: Some("ns-a".into()),
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes/status".into()],
                    verbs: vec!["patch".into(), "update".into()],
                    namespace: Some("ns-b".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let mut spec = test_spec(DiscoveryPolicy::default());
        spec.status_strip = vec![cupeler_types::StatusStripRule::whole_status(
            route_gvr.clone(),
        )];

        let errs = validate_discovery_rbac(&target_disjoint, &spec)
            .expect_err("disjoint read (ns-a) and status-write (ns-b) must fail validation");
        assert!(
            errs.iter().any(|e| e.contains("do not overlap")),
            "expected overlap error, got {errs:?}"
        );

        let key_a = ObjectKey::namespaced(route_gvr.clone(), "ns-a", "r1");
        let key_b = ObjectKey::namespaced(route_gvr.clone(), "ns-b", "r2");
        let fp = discover_footprint(&target_disjoint, &spec);
        assert!(fp.allows_input(&key_a));
        assert!(!fp.allows_input(&key_b));
        assert!(!fp.allows_status_output(&key_a));
        assert!(!fp.allows_status_output(&key_b));
        assert!(!fp.allows_any(&key_b));
        assert!(!target_disjoint.can_strip_status(&key_a));
        assert!(!target_disjoint.can_strip_status(&key_b));

        // Partial overlap ({ns-a, ns-b} read ∩ {ns-b, ns-c} status-write = {ns-b})
        let mut target_partial = target_disjoint;
        target_partial.rbac_rules[0].namespace = Some("ns-b".into());
        target_partial.rbac_rules.push(RbacRule {
            api_groups: vec!["gateway.networking.k8s.io".into()],
            resources: vec!["tcproutes".into()],
            verbs: vec!["get".into(), "list".into(), "watch".into()],
            namespace: Some("ns-a".into()),
            ..Default::default()
        });
        target_partial.rbac_rules.push(RbacRule {
            api_groups: vec!["gateway.networking.k8s.io".into()],
            resources: vec!["tcproutes/status".into()],
            verbs: vec!["patch".into()],
            namespace: Some("ns-c".into()),
            ..Default::default()
        });

        assert!(validate_discovery_rbac(&target_partial, &spec).is_ok());
        let fp_partial = discover_footprint(&target_partial, &spec);
        let key_c = ObjectKey::namespaced(route_gvr, "ns-c", "r3");
        assert!(!fp_partial.allows_status_output(&key_a));
        assert!(fp_partial.allows_status_output(&key_b));
        assert!(!fp_partial.allows_status_output(&key_c));
        assert!(!fp_partial.allows_any(&key_c));
    }

    #[test]
    fn generic_controller_managers_exclude_interactive_clis() {
        assert!(is_generic_controller_manager("manager"));
        assert!(is_generic_controller_manager("controller"));
        assert!(is_generic_controller_manager("Go-http-client"));
        assert!(!is_generic_controller_manager("kubectl"));
        assert!(!is_generic_controller_manager("kubectl-patch"));
        assert!(!is_generic_controller_manager("helm"));
        assert!(is_generic_field_manager("kubectl"));
        assert!(is_generic_field_manager("kubectl-patch"));
        assert!(is_generic_field_manager("helm"));
    }
}
