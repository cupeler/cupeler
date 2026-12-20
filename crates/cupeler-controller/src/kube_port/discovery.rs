//! Target workload introspection, RBAC/API-group discovery, CRD manifest
//! fetching, cluster snapshotting, and bounded quiescence observation frames
//! for [`KubeClusterPort`].

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use cupeler_core::discovery::{
    ControllerTargetInfo, DiscoveredFootprint, RbacRule, ResourceScope,
    builtin_group_default_version,
};
use cupeler_core::hash::DeterministicHasher;
use cupeler_core::ownership::is_noise_gvr;
use cupeler_core::quiescence::{ObjectVersionSample, ObservationFrame};
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::SandboxError;
use cupeler_sandbox::manifests::{
    SANDBOX_NAMESPACE_LABEL_SELECTOR, SANDBOX_NAMESPACE_PREFIX, is_sandbox_namespace,
};
use cupeler_types::{GvrSelector, ObjectKey, TargetRef};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::Namespace;
use k8s_openapi::api::rbac::v1::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, Subject,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{APIGroupList, APIResourceList, Time};
use kube::api::{Api, ListParams};
use kube::core::{ApiResource, DynamicObject};
use serde_json::{Value, json};

use super::{
    CachedResourceMeta, KubeClusterPort, api_resource_for_gvr, is_status_code, list_all_typed,
    list_all_typed_with_params, map_kube_error,
};
use crate::port::{PortError, validate_target_ref};

const KNOWN_CLUSTER_SCOPED_RESOURCES: &[(&str, &str)] = &[
    ("", "namespaces"),
    ("", "nodes"),
    ("", "persistentvolumes"),
    ("storage.k8s.io", "storageclasses"),
    ("storage.k8s.io", "csidrivers"),
    ("storage.k8s.io", "csinodes"),
    ("rbac.authorization.k8s.io", "clusterroles"),
    ("rbac.authorization.k8s.io", "clusterrolebindings"),
    ("apiextensions.k8s.io", "customresourcedefinitions"),
    ("gateway.networking.k8s.io", "gatewayclasses"),
    ("scheduling.k8s.io", "priorityclasses"),
    ("networking.k8s.io", "ingressclasses"),
    ("node.k8s.io", "runtimeclasses"),
];

pub(super) fn resolve_target_service_account(dep: &Deployment) -> String {
    dep.spec
        .template
        .spec
        .as_ref()
        .and_then(|s| {
            s.service_account_name
                .as_deref()
                .or(s.service_account.as_deref())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

fn subject_matches_sa(
    subject: &Subject,
    binding_ns: Option<&str>,
    target_ns: &str,
    sa_name: &str,
) -> bool {
    match subject.kind.as_str() {
        "ServiceAccount" => {
            if !subject.api_group.as_deref().is_none_or(str::is_empty) {
                return false;
            }
            let subj_ns = subject.namespace.as_deref().or(binding_ns);
            subject.name == sa_name && subj_ns == Some(target_ns)
        }
        "User" => {
            subject
                .api_group
                .as_deref()
                .is_none_or(|g| g.is_empty() || g == "rbac.authorization.k8s.io")
                && subject.name == format!("system:serviceaccount:{target_ns}:{sa_name}")
        }
        "Group" => {
            subject
                .api_group
                .as_deref()
                .is_none_or(|g| g.is_empty() || g == "rbac.authorization.k8s.io")
                && (subject.name == format!("system:serviceaccounts:{target_ns}")
                    || subject.name == "system:serviceaccounts"
                    || subject.name == "system:authenticated")
        }
        _ => false,
    }
}

fn convert_policy_rules(
    rules: Option<&[PolicyRule]>,
    namespace: Option<&str>,
    out: &mut Vec<RbacRule>,
) {
    for rule in rules.into_iter().flatten() {
        let api_groups = rule.api_groups.clone().unwrap_or_default();
        let resources = rule.resources.clone().unwrap_or_default();
        let verbs = rule.verbs.clone();
        if api_groups.is_empty() || resources.is_empty() || verbs.is_empty() {
            continue;
        }
        out.push(RbacRule {
            api_groups,
            resources,
            verbs,
            namespace: namespace.map(str::to_string),
            resource_names: rule.resource_names.clone().unwrap_or_default(),
        });
    }
}

fn last_manager_from_object(obj: &StoredObject) -> Option<String> {
    let entries = obj
        .raw
        .pointer("/metadata/managedFields")
        .and_then(Value::as_array)?;
    let mut best_timed: Option<(Time, &str)> = None;
    let mut last_seen: Option<&str> = None;
    for entry in entries {
        let Some(mgr) = entry.get("manager").and_then(Value::as_str) else {
            continue;
        };
        last_seen = Some(mgr);
        if let Some(time_val) = entry.get("time")
            && let Ok(ts) = serde_json::from_value::<Time>(time_val.clone())
            && best_timed.as_ref().is_none_or(|(best_t, _)| ts >= *best_t)
        {
            best_timed = Some((ts, mgr));
        }
    }
    best_timed
        .map(|(_, mgr)| mgr)
        .or(last_seen)
        .map(str::to_string)
}

fn dynamic_object_to_stored(
    gvr: &GvrSelector,
    ar: &kube::core::ApiResource,
    list_item_kind: Option<&str>,
    item: &DynamicObject,
) -> Result<Option<StoredObject>, PortError> {
    let Some(name) = item.metadata.name.clone() else {
        return Ok(None);
    };
    let key = match item.metadata.namespace.clone().filter(|n| !n.is_empty()) {
        Some(ns) => ObjectKey::namespaced(gvr.clone(), ns, name),
        None => ObjectKey::cluster(gvr.clone(), name),
    };
    let mut raw = serde_json::to_value(item).map_err(|err| PortError::Invalid(err.to_string()))?;
    if let Some(map) = raw.as_object_mut() {
        if !map
            .get("apiVersion")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        {
            map.insert("apiVersion".into(), Value::String(ar.api_version.clone()));
        }
        if !map
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
            && let Some(kind) = list_item_kind
        {
            map.insert("kind".into(), Value::String(kind.to_string()));
        }
    }
    Ok(Some(StoredObject::new(key, raw)))
}

fn collect_scoped_gvrs(footprint: &DiscoveredFootprint) -> BTreeMap<GvrSelector, ResourceScope> {
    let mut out: BTreeMap<GvrSelector, ResourceScope> = BTreeMap::new();
    let merge = |map: &mut BTreeMap<GvrSelector, ResourceScope>,
                 gvr: &GvrSelector,
                 scope: ResourceScope| match map.get_mut(gvr) {
        Some(existing) => existing.union_with(scope),
        None => {
            map.insert(gvr.clone(), scope);
        }
    };
    for (gvr, scope) in footprint
        .input_scopes
        .iter()
        .chain(footprint.output_scopes.iter())
        .chain(footprint.status_output_scopes.iter())
    {
        merge(&mut out, gvr, scope.clone());
    }
    for gvr in footprint
        .input_gvrs
        .iter()
        .chain(footprint.output_gvrs.iter())
        .chain(footprint.status_output_gvrs.iter())
    {
        out.entry(gvr.clone()).or_insert(ResourceScope::Cluster);
    }
    out
}

#[derive(Default)]
struct SandboxNamespaceFilter {
    sandbox_namespaces: BTreeSet<String>,
    non_sandbox_checked: BTreeSet<String>,
}

impl SandboxNamespaceFilter {
    async fn load(client: &kube::Client) -> Result<Self, PortError> {
        let ns_api: Api<Namespace> = Api::all(client.clone());
        let lp = ListParams::default().labels(SANDBOX_NAMESPACE_LABEL_SELECTOR);
        let mut sandbox_namespaces = BTreeSet::new();
        for ns in list_all_typed_with_params(&ns_api, &lp)
            .await
            .map_err(map_kube_error)?
        {
            if is_sandbox_namespace(&ns)
                && let Some(name) = ns.metadata.name.filter(|n| !n.is_empty())
            {
                sandbox_namespaces.insert(name);
            }
        }
        Ok(Self {
            sandbox_namespaces,
            non_sandbox_checked: BTreeSet::new(),
        })
    }

    async fn is_namespace_excluded(
        &mut self,
        client: &kube::Client,
        ns_name: &str,
    ) -> Result<bool, PortError> {
        if ns_name.is_empty() {
            return Ok(false);
        }
        if self.sandbox_namespaces.contains(ns_name) {
            return Ok(true);
        }
        if !ns_name.starts_with(SANDBOX_NAMESPACE_PREFIX)
            || self.non_sandbox_checked.contains(ns_name)
        {
            return Ok(false);
        }
        let ns_api: Api<Namespace> = Api::all(client.clone());
        if let Some(ns_obj) = ns_api.get_opt(ns_name).await.map_err(map_kube_error)?
            && is_sandbox_namespace(&ns_obj)
        {
            self.sandbox_namespaces.insert(ns_name.to_string());
            return Ok(true);
        }
        self.non_sandbox_checked.insert(ns_name.to_string());
        Ok(false)
    }

    async fn is_excluded(
        &mut self,
        client: &kube::Client,
        key: &ObjectKey,
    ) -> Result<bool, PortError> {
        let candidate = if key.gvr.group.is_empty() && key.gvr.resource == "namespaces" {
            Some(key.name.as_str())
        } else {
            key.namespace.as_deref()
        };
        match candidate {
            Some(ns_name) => self.is_namespace_excluded(client, ns_name).await,
            None => Ok(false),
        }
    }
}

impl KubeClusterPort {
    fn is_gvr_namespaced(&self, gvr: &GvrSelector) -> bool {
        let key = (gvr.group.clone(), gvr.version.clone(), gvr.resource.clone());
        if let Ok(guard) = self.resource_meta.lock() {
            if let Some(meta) = guard.get(&key) {
                return meta.namespaced;
            }
            if let Some((_, meta)) = guard
                .iter()
                .find(|((g, _, r), _)| g == &gvr.group && r == &gvr.resource)
            {
                return meta.namespaced;
            }
        }
        !KNOWN_CLUSTER_SCOPED_RESOURCES
            .iter()
            .any(|&(g, r)| g == gvr.group && r == gvr.resource)
    }

    fn cached_kind_for_gvr(&self, gvr: &GvrSelector) -> Option<String> {
        let key = (gvr.group.clone(), gvr.version.clone(), gvr.resource.clone());
        let guard = self.resource_meta.lock().ok()?;
        guard
            .get(&key)
            .filter(|m| !m.kind.is_empty())
            .map(|m| m.kind.clone())
            .or_else(|| {
                guard
                    .iter()
                    .find(|((g, _, r), m)| {
                        g == &gvr.group && r == &gvr.resource && !m.kind.is_empty()
                    })
                    .map(|(_, m)| m.kind.clone())
            })
    }

    pub(super) fn record_api_resource_list(
        &self,
        group: &str,
        version: &str,
        list: &APIResourceList,
        served_versions: &mut BTreeMap<(String, String), String>,
        non_listable_resources: &mut BTreeSet<(String, String)>,
    ) {
        let status_subresources: BTreeSet<&str> = list
            .resources
            .iter()
            .filter_map(|res| {
                res.name
                    .strip_suffix("/status")
                    .filter(|plural| !plural.contains('/'))
            })
            .collect();
        self.evict_group_version_meta(group, version);
        let mut cache = self.resource_meta.lock().ok();
        for res in &list.resources {
            if res.name.contains('/') {
                continue;
            }
            if let Entry::Vacant(entry) =
                served_versions.entry((group.to_string(), res.name.clone()))
            {
                entry.insert(version.to_string());
                if !res.verbs.iter().any(|v| v == "list") {
                    non_listable_resources.insert((group.to_string(), res.name.clone()));
                }
            }
            if let Some(guard) = cache.as_deref_mut() {
                guard.insert(
                    (group.to_string(), version.to_string(), res.name.clone()),
                    CachedResourceMeta {
                        namespaced: res.namespaced,
                        kind: res.kind.clone(),
                        has_status_subresource: status_subresources.contains(res.name.as_str()),
                    },
                );
            }
        }
    }

    fn evict_group_version_meta(&self, group: &str, version: &str) {
        if let Ok(mut guard) = self.resource_meta.lock() {
            guard.retain(|(g, v, _), _| !(g == group && v == version));
        }
        if let Ok(mut guard) = self.crd_status_defaults.lock() {
            guard.retain(|(g, v, _), _| !(g == group && (v == version || v.is_empty())));
        }
    }

    fn cache_key_for_gvr(&self, gvr: &GvrSelector) -> (String, String, String) {
        let ver = if gvr.version.is_empty() {
            builtin_group_default_version(&gvr.group).unwrap_or("v1")
        } else {
            gvr.version.as_str()
        };
        (gvr.group.clone(), ver.to_string(), gvr.resource.clone())
    }

    pub(super) fn invalidate_resource_meta(&self, gvr: &GvrSelector) {
        if gvr.version.is_empty() {
            if let Ok(mut guard) = self.resource_meta.lock() {
                guard.retain(|(g, _, r), _| !(g == &gvr.group && r == &gvr.resource));
            }
            if let Ok(mut guard) = self.crd_status_defaults.lock() {
                guard.retain(|(g, _, r), _| !(g == &gvr.group && r == &gvr.resource));
            }
            return;
        }
        let cache_key = self.cache_key_for_gvr(gvr);
        if let Ok(mut guard) = self.resource_meta.lock() {
            guard.remove(&cache_key);
        }
        if let Ok(mut guard) = self.crd_status_defaults.lock() {
            guard.remove(&cache_key);
        }
    }

    pub(super) async fn crd_whole_status_default(
        &self,
        gvr: &GvrSelector,
    ) -> Result<Option<Value>, PortError> {
        if builtin_group_default_version(&gvr.group).is_some() {
            return Ok(None);
        }
        let resolved_cached_ver = if gvr.version.is_empty() {
            self.resource_meta.lock().ok().and_then(|guard| {
                guard
                    .keys()
                    .find(|(g, _, r)| g == &gvr.group && r == &gvr.resource)
                    .map(|(_, v, _)| v.clone())
            })
        } else {
            Some(gvr.version.clone())
        };
        if let Some(ref ver) = resolved_cached_ver {
            let lookup_key = (gvr.group.clone(), ver.clone(), gvr.resource.clone());
            if let Ok(guard) = self.crd_status_defaults.lock()
                && let Some(cached) = guard.get(&lookup_key)
            {
                return Ok(cached.clone());
            }
        }
        let crd_ar = ApiResource {
            group: "apiextensions.k8s.io".into(),
            version: "v1".into(),
            api_version: "apiextensions.k8s.io/v1".into(),
            kind: "CustomResourceDefinition".into(),
            plural: "customresourcedefinitions".into(),
        };
        let crd_name = format!("{}.{}", gvr.resource, gvr.group);
        let api: Api<DynamicObject> = Api::all_with(self.client.clone(), &crd_ar);
        let fetched = match api.get_opt(&crd_name).await {
            Ok(opt) => opt,
            Err(ref err) if is_status_code(err, 403) || is_status_code(err, 404) => {
                return Ok(None);
            }
            Err(err) => return Err(map_kube_error(err)),
        };
        let (store_ver, computed) = match fetched {
            None => (
                resolved_cached_ver.unwrap_or_else(|| gvr.version.clone()),
                None,
            ),
            Some(crd_obj) => {
                let crd_json = serde_json::to_value(&crd_obj)
                    .map_err(|err| PortError::Invalid(err.to_string()))?;
                let req_ver = if gvr.version.is_empty() {
                    resolved_cached_ver.as_deref().unwrap_or("")
                } else {
                    gvr.version.as_str()
                };
                match extract_crd_status_default(&crd_json, req_ver) {
                    Some((ver, default_opt)) => (ver, default_opt),
                    None => (
                        resolved_cached_ver.unwrap_or_else(|| gvr.version.clone()),
                        None,
                    ),
                }
            }
        };
        let cache_key = (gvr.group.clone(), store_ver, gvr.resource.clone());
        if let Ok(mut guard) = self.crd_status_defaults.lock() {
            guard.insert(cache_key, computed.clone());
        }
        Ok(computed)
    }

    pub(super) async fn gvr_has_status_subresource(
        &self,
        gvr: &GvrSelector,
    ) -> Result<bool, PortError> {
        let cache_key = self.cache_key_for_gvr(gvr);
        let ver = cache_key.1.as_str();
        if let Ok(guard) = self.resource_meta.lock()
            && let Some(meta) = guard.get(&cache_key)
        {
            return Ok(meta.has_status_subresource);
        }
        let uri = if gvr.group.is_empty() {
            format!("/api/{ver}")
        } else {
            format!("/apis/{}/{ver}", gvr.group)
        };
        let list: APIResourceList = match self.fetch_api_json(&uri).await {
            Ok(list) => list,
            Err(ref err) if is_status_code(err, 404) => {
                self.evict_group_version_meta(&gvr.group, ver);
                return Ok(false);
            }
            Err(err) => return Err(map_kube_error(err)),
        };
        self.record_api_resource_list(
            &gvr.group,
            ver,
            &list,
            &mut BTreeMap::new(),
            &mut BTreeSet::new(),
        );
        Ok(self
            .resource_meta
            .lock()
            .ok()
            .and_then(|guard| guard.get(&cache_key).map(|m| m.has_status_subresource))
            .unwrap_or(false))
    }

    async fn collect_rbac_rules(
        &self,
        target_ns: &str,
        sa_name: &str,
    ) -> Result<Vec<RbacRule>, PortError> {
        let mut out = Vec::new();
        let mut cluster_role_cache: BTreeMap<String, Option<ClusterRole>> = BTreeMap::new();
        let mut role_cache: BTreeMap<(String, String), Option<Role>> = BTreeMap::new();

        let crbs: Api<ClusterRoleBinding> = Api::all(self.client.clone());
        let cr_api: Api<ClusterRole> = Api::all(self.client.clone());
        for crb in list_all_typed(&crbs).await.map_err(map_kube_error)? {
            let matches = crb
                .subjects
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|s| subject_matches_sa(s, None, target_ns, sa_name));
            if !matches
                || crb.role_ref.kind != "ClusterRole"
                || crb
                    .role_ref
                    .api_group
                    .as_deref()
                    .is_some_and(|g| !g.is_empty() && g != "rbac.authorization.k8s.io")
            {
                continue;
            }
            let role_name = crb.role_ref.name;
            if !cluster_role_cache.contains_key(&role_name) {
                let fetched = cr_api.get_opt(&role_name).await.map_err(map_kube_error)?;
                cluster_role_cache.insert(role_name.clone(), fetched);
            }
            if let Some(Some(cr)) = cluster_role_cache.get(&role_name) {
                convert_policy_rules(cr.rules.as_deref(), None, &mut out);
            }
        }

        let mut sandbox_filter = SandboxNamespaceFilter::load(&self.client).await?;
        let rbs: Api<RoleBinding> = Api::all(self.client.clone());
        for rb in list_all_typed(&rbs).await.map_err(map_kube_error)? {
            let Some(rb_ns) = rb.metadata.namespace.as_deref().filter(|n| !n.is_empty()) else {
                continue;
            };
            if sandbox_filter
                .is_namespace_excluded(&self.client, rb_ns)
                .await?
            {
                continue;
            }
            let matches = rb
                .subjects
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|s| subject_matches_sa(s, Some(rb_ns), target_ns, sa_name));
            if !matches
                || rb
                    .role_ref
                    .api_group
                    .as_deref()
                    .is_some_and(|g| !g.is_empty() && g != "rbac.authorization.k8s.io")
            {
                continue;
            }
            match rb.role_ref.kind.as_str() {
                "ClusterRole" => {
                    let role_name = rb.role_ref.name;
                    if !cluster_role_cache.contains_key(&role_name) {
                        let fetched = cr_api.get_opt(&role_name).await.map_err(map_kube_error)?;
                        cluster_role_cache.insert(role_name.clone(), fetched);
                    }
                    if let Some(Some(cr)) = cluster_role_cache.get(&role_name) {
                        convert_policy_rules(cr.rules.as_deref(), Some(rb_ns), &mut out);
                    }
                }
                "Role" => {
                    let key = (rb_ns.to_string(), rb.role_ref.name.clone());
                    if !role_cache.contains_key(&key) {
                        let role_api: Api<Role> = Api::namespaced(self.client.clone(), rb_ns);
                        let fetched = role_api
                            .get_opt(&rb.role_ref.name)
                            .await
                            .map_err(map_kube_error)?;
                        role_cache.insert(key.clone(), fetched);
                    }
                    if let Some(Some(role)) = role_cache.get(&key) {
                        convert_policy_rules(role.rules.as_deref(), Some(rb_ns), &mut out);
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    async fn discover_apis(
        &self,
        rbac_rules: &[RbacRule],
    ) -> Result<
        (
            BTreeMap<(String, String), String>,
            BTreeSet<(String, String)>,
        ),
        PortError,
    > {
        let mut served_versions = BTreeMap::new();
        let mut non_listable_resources = BTreeSet::new();

        let core_list: APIResourceList = match self.fetch_api_json("/api/v1").await {
            Ok(list) => list,
            Err(err) => {
                if is_status_code(&err, 404) {
                    self.evict_group_version_meta("", "v1");
                }
                return Err(map_kube_error(err));
            }
        };
        self.record_api_resource_list(
            "",
            "v1",
            &core_list,
            &mut served_versions,
            &mut non_listable_resources,
        );

        let group_list: APIGroupList =
            self.fetch_api_json("/apis").await.map_err(map_kube_error)?;
        let has_wildcard_group = rbac_rules
            .iter()
            .any(|r| r.api_groups.iter().any(|g| g == "*"));
        let explicit_groups: BTreeSet<&str> = rbac_rules
            .iter()
            .flat_map(|r| r.api_groups.iter().map(String::as_str))
            .filter(|g| !g.is_empty() && *g != "*")
            .collect();

        for group in group_list.groups {
            let group_name = group.name.as_str();
            let is_explicit = explicit_groups.contains(group_name);
            if !has_wildcard_group && !is_explicit {
                continue;
            }
            let mut versions_to_query: Vec<&str> = Vec::new();
            if let Some(preferred) = group
                .preferred_version
                .as_ref()
                .map(|v| v.version.as_str())
                .filter(|v| !v.is_empty())
            {
                versions_to_query.push(preferred);
            }
            for gv in &group.versions {
                let ver = gv.version.as_str();
                if !ver.is_empty() && !versions_to_query.contains(&ver) {
                    versions_to_query.push(ver);
                }
            }
            for (idx, version) in versions_to_query.into_iter().enumerate() {
                let is_preferred = idx == 0;
                let uri = format!("/apis/{group_name}/{version}");
                match self.fetch_api_json::<APIResourceList>(&uri).await {
                    Ok(list) => {
                        self.record_api_resource_list(
                            group_name,
                            version,
                            &list,
                            &mut served_versions,
                            &mut non_listable_resources,
                        );
                    }
                    Err(ref err) if is_status_code(err, 404) => {
                        self.evict_group_version_meta(group_name, version);
                    }
                    Err(ref err) if (!is_explicit || !is_preferred) && is_status_code(err, 503) => {
                        tracing::warn!(
                            group = group_name,
                            version = version,
                            error = %err,
                            "skipping unavailable aggregated APIService during API discovery"
                        );
                    }
                    Err(err) => return Err(map_kube_error(err)),
                }
            }
        }
        Ok((served_versions, non_listable_resources))
    }

    async fn fetch_api_json<T: serde::de::DeserializeOwned>(
        &self,
        uri: &str,
    ) -> Result<T, kube::Error> {
        let req = http::Request::builder()
            .method("GET")
            .uri(uri)
            .body(Vec::new())
            .expect("valid discovery GET URI");
        self.client.request::<T>(req).await
    }

    pub(super) async fn inspect_target_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let deployments: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = deployments
            .get(&target_ref.name)
            .await
            .map_err(map_kube_error)?;

        let service_account = resolve_target_service_account(&dep);
        let containers = dep
            .spec
            .template
            .spec
            .as_ref()
            .map(|s| s.containers.as_slice())
            .unwrap_or(&[]);
        let default_container_ann = dep
            .spec
            .template
            .metadata
            .as_ref()
            .and_then(|m| m.annotations.as_ref())
            .and_then(|a| a.get("kubectl.kubernetes.io/default-container"))
            .map(String::as_str);
        let container = default_container_ann
            .and_then(|name| containers.iter().find(|c| c.name == name))
            .or_else(|| containers.first());
        let (container_name, image, args) = match container {
            Some(c) => (
                c.name.clone(),
                c.image.clone().unwrap_or_default(),
                c.args.clone().unwrap_or_default(),
            ),
            None => (String::new(), String::new(), Vec::new()),
        };

        let rbac_rules = self.collect_rbac_rules(target_ns, &service_account).await?;
        let (served_versions, non_listable_resources) = self.discover_apis(&rbac_rules).await?;

        Ok(ControllerTargetInfo {
            deployment_name: target_ref.name.clone(),
            namespace: target_ns.to_string(),
            service_account,
            container_name,
            image,
            args,
            rbac_rules,
            served_versions,
            non_listable_resources,
        })
    }

    pub(super) async fn crd_manifests_for_gvrs_async(
        &self,
        gvrs: &BTreeSet<GvrSelector>,
    ) -> Result<Vec<Value>, PortError> {
        let mut requested_by_crd: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        for gvr in gvrs {
            if builtin_group_default_version(&gvr.group).is_some() {
                continue;
            }
            let entry = requested_by_crd
                .entry(format!("{}.{}", gvr.resource, gvr.group))
                .or_default();
            if !gvr.version.is_empty() {
                entry.insert(gvr.version.as_str());
            }
        }
        if requested_by_crd.is_empty() {
            return Ok(Vec::new());
        }
        let crd_ar = ApiResource {
            group: "apiextensions.k8s.io".into(),
            version: "v1".into(),
            api_version: "apiextensions.k8s.io/v1".into(),
            kind: "CustomResourceDefinition".into(),
            plural: "customresourcedefinitions".into(),
        };
        let api: Api<DynamicObject> = Api::all_with(self.client.clone(), &crd_ar);
        let mut out = Vec::with_capacity(requested_by_crd.len());
        for (name, requested_versions) in requested_by_crd {
            let Some(obj) = api.get_opt(&name).await.map_err(map_kube_error)? else {
                continue;
            };
            let mut val =
                serde_json::to_value(&obj).map_err(|err| PortError::Invalid(err.to_string()))?;
            if let Some(map) = val.as_object_mut() {
                if !map
                    .get("apiVersion")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                {
                    map.insert(
                        "apiVersion".into(),
                        Value::String("apiextensions.k8s.io/v1".into()),
                    );
                }
                if !map
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                {
                    map.insert(
                        "kind".into(),
                        Value::String("CustomResourceDefinition".into()),
                    );
                }
            }
            normalize_crd_conversion(&name, &mut val, &requested_versions)?;
            out.push(val);
        }
        Ok(out)
    }

    async fn for_each_gvr_object_in_scope<F>(
        &self,
        gvr: &GvrSelector,
        scope: &ResourceScope,
        sandbox_filter: &mut SandboxNamespaceFilter,
        mut on_object: F,
    ) -> Result<(), PortError>
    where
        F: FnMut(StoredObject),
    {
        let ar = api_resource_for_gvr(gvr);
        let namespaced = self.is_gvr_namespaced(gvr);
        if !namespaced && matches!(scope, ResourceScope::Namespaces(_)) {
            return Ok(());
        }
        let cached_kind = self.cached_kind_for_gvr(gvr);
        let apis: Vec<Api<DynamicObject>> = match (namespaced, scope) {
            (true, ResourceScope::Namespaces(ns_set)) => ns_set
                .iter()
                .filter(|ns| !sandbox_filter.sandbox_namespaces.contains(ns.as_str()))
                .map(|ns| Api::namespaced_with(self.client.clone(), ns, &ar))
                .collect(),
            _ => vec![Api::all_with(self.client.clone(), &ar)],
        };
        let mut saw_any_page = false;
        for api in apis {
            let mut list_kind: Option<String> = None;
            let mut continue_token: Option<String> = None;
            loop {
                let mut lp = ListParams::default().limit(super::DEFAULT_LIST_PAGE_LIMIT);
                if let Some(tok) = continue_token.as_deref() {
                    lp = lp.continue_token(tok);
                }
                let page = match api.list(&lp).await.map_err(map_kube_error) {
                    Ok(page) => {
                        saw_any_page = true;
                        page
                    }
                    Err(PortError::NotFound(msg)) => {
                        if saw_any_page || continue_token.is_some() {
                            return Err(PortError::Transport(format!(
                                "incomplete paginated/multi-namespace list for {gvr}: {msg}"
                            )));
                        }
                        return Ok(());
                    }
                    Err(err) => return Err(err),
                };
                if list_kind.is_none() && !page.types.kind.is_empty() {
                    list_kind = Some(page.types.kind);
                }
                let item_kind = list_kind
                    .as_deref()
                    .and_then(|k| k.strip_suffix("List"))
                    .filter(|k| !k.is_empty())
                    .or(cached_kind.as_deref());
                for item in &page.items {
                    if let Some(stored) = dynamic_object_to_stored(gvr, &ar, item_kind, item)? {
                        if sandbox_filter
                            .is_excluded(&self.client, &stored.key)
                            .await?
                        {
                            continue;
                        }
                        on_object(stored);
                    }
                }
                continue_token = page.metadata.continue_.filter(|c| !c.is_empty());
                if continue_token.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }

    pub(super) async fn snapshot_cluster_async(
        &self,
        footprint: &DiscoveredFootprint,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError> {
        let scoped = collect_scoped_gvrs(footprint);
        let mut sandbox_filter = if scoped.is_empty() && target_ns.is_empty() {
            SandboxNamespaceFilter::default()
        } else {
            SandboxNamespaceFilter::load(&self.client).await?
        };
        let mut snap = ClusterSnapshot::default();
        for (gvr, scope) in &scoped {
            if is_noise_gvr(gvr) {
                continue;
            }
            self.for_each_gvr_object_in_scope(gvr, scope, &mut sandbox_filter, |obj| {
                if footprint.allows_any(&obj.key) {
                    snap.insert(obj);
                }
            })
            .await?;
        }

        if !target_ns.is_empty() {
            let lease_gvr = GvrSelector::new("coordination.k8s.io", "v1", "leases");
            let lease_scope = ResourceScope::from_namespace(Some(target_ns));
            self.for_each_gvr_object_in_scope(
                &lease_gvr,
                &lease_scope,
                &mut sandbox_filter,
                |obj| {
                    snap.insert(obj);
                },
            )
            .await?;
        }

        let mut referenced_namespaces: BTreeSet<String> = snap
            .objects
            .keys()
            .filter_map(|k| k.namespace.clone())
            .collect();
        if !target_ns.is_empty() {
            referenced_namespaces.insert(target_ns.to_string());
        }
        for scope in footprint.creatable_output_scopes.values() {
            if let ResourceScope::Namespaces(ns_set) = scope {
                for ns in ns_set {
                    if !ns.is_empty() {
                        referenced_namespaces.insert(ns.clone());
                    }
                }
            }
        }
        let ns_gvr = GvrSelector::core("v1", "namespaces");
        let ns_api: Api<Namespace> = Api::all(self.client.clone());
        for ns in referenced_namespaces {
            if sandbox_filter
                .is_namespace_excluded(&self.client, &ns)
                .await?
            {
                continue;
            }
            let ns_key = ObjectKey::cluster(ns_gvr.clone(), &ns);
            if snap.objects.contains_key(&ns_key) {
                continue;
            }
            if let Some(ns_obj) = ns_api.get_opt(&ns).await.map_err(map_kube_error)? {
                if is_sandbox_namespace(&ns_obj) {
                    continue;
                }
                let mut raw = serde_json::to_value(&ns_obj)
                    .map_err(|err| PortError::Invalid(err.to_string()))?;
                if let Some(map) = raw.as_object_mut() {
                    if !map
                        .get("apiVersion")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    {
                        map.insert("apiVersion".into(), Value::String("v1".into()));
                    }
                    if !map
                        .get("kind")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    {
                        map.insert("kind".into(), Value::String("Namespace".into()));
                    }
                }
                snap.insert(StoredObject::new(ns_key, raw));
            }
        }
        Ok(snap)
    }

    pub(super) async fn observation_frames_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
        quiet_period_secs: u64,
    ) -> Result<Vec<ObservationFrame>, PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let scoped = collect_scoped_gvrs(footprint);
        let scope_key = scope_fingerprint(&scoped);
        let mut sandbox_filter = if scoped.is_empty() {
            SandboxNamespaceFilter::default()
        } else {
            SandboxNamespaceFilter::load(&self.client).await?
        };

        let scan_started_at = (self.clock)();
        let mut versions = BTreeMap::new();
        for (gvr, scope) in &scoped {
            if is_noise_gvr(gvr) {
                continue;
            }
            self.for_each_gvr_object_in_scope(gvr, scope, &mut sandbox_filter, |obj| {
                if !footprint.allows_any(&obj.key) {
                    return;
                }
                let sample = ObjectVersionSample {
                    generation: obj.generation(),
                    resource_version: obj.resource_version().unwrap_or("").to_string(),
                    last_manager: last_manager_from_object(&obj),
                    field_owners: obj.managed_field_path_owners(),
                };
                versions.insert(obj.key, sample);
            })
            .await?;
        }
        let scan_finished_at = (self.clock)();

        let scan_ts = scan_finished_at.max(scan_started_at);
        let protect_secs = super::protect_secs_for_quiet_period(quiet_period_secs);
        let mut guard = self
            .observation_history
            .lock()
            .map_err(|_| PortError::Transport("observation history lock poisoned".into()))?;
        let Some(entry) = guard.get_or_admit_with_protect(
            (target_ns.to_string(), target_ref.name.clone(), scope_key),
            scan_ts,
            self.config.max_observation_scopes,
            protect_secs,
            quiet_period_secs,
        ) else {
            let frame = ObservationFrame {
                timestamp_secs: scan_ts,
                versions,
            };
            return Ok(if since_ts.is_none_or(|s| frame.timestamp_secs >= s) {
                vec![frame]
            } else {
                Vec::new()
            });
        };
        entry.sample_count = entry.sample_count.saturating_add(1);
        let (timestamp_secs, changed, prev_ts_opt) = match entry.frames.back() {
            None => (scan_ts, true, None),
            Some(prev) => {
                let differs = version_maps_differ(&prev.versions, &versions);
                let ts = if differs {
                    scan_ts
                } else {
                    scan_started_at.max(prev.timestamp_secs)
                };
                (ts, differs, Some(prev.timestamp_secs))
            }
        };
        match prev_ts_opt {
            None => {
                entry.stable_since_ts = scan_ts;
                entry.observed_quiet_secs = 0;
            }
            Some(_) if changed => {
                entry.change_count = entry.change_count.saturating_add(1);
                entry.stable_since_ts = scan_ts;
                entry.observed_quiet_secs = 0;
            }
            Some(prev_ts) => {
                if since_ts.is_some_and(|s| prev_ts < s) {
                    entry.stable_since_ts = timestamp_secs;
                    entry.observed_quiet_secs = 0;
                } else {
                    let effective_since = match since_ts {
                        None => entry.stable_since_ts,
                        Some(s) => entry
                            .frames
                            .iter()
                            .find(|f| f.timestamp_secs >= s)
                            .map_or(timestamp_secs, |f| {
                                entry.stable_since_ts.max(f.timestamp_secs)
                            }),
                    };
                    entry.observed_quiet_secs = timestamp_secs.saturating_sub(effective_since);
                }
            }
        }
        let history = &mut entry.frames;

        // Collapse redundant middle identical frames while preserving both the
        // long-idle baseline and any `since_ts` post-remediation boundary.
        if !changed
            && history.len() >= 2
            && let Some(prev2) = history.get(history.len() - 2)
            && !version_maps_differ(&prev2.versions, &versions)
            && since_ts.is_none_or(|s| prev2.timestamp_secs >= s)
        {
            history.pop_back();
        }
        history.push_back(ObservationFrame {
            timestamp_secs,
            versions,
        });
        while history.len() > self.config.max_observation_frames {
            history.pop_front();
        }
        Ok(history
            .iter()
            .filter(|f| since_ts.is_none_or(|s| f.timestamp_secs >= s))
            .cloned()
            .collect())
    }
}

pub(super) fn extract_crd_status_default(
    crd_json: &Value,
    version: &str,
) -> Option<(String, Option<Value>)> {
    let versions = crd_json.pointer("/spec/versions")?.as_array()?;
    let ver_entry = if version.is_empty() {
        versions
            .iter()
            .find(|v| v.get("served").and_then(Value::as_bool).unwrap_or(false))
            .or_else(|| versions.first())
    } else {
        versions
            .iter()
            .find(|v| v.get("name").and_then(Value::as_str) == Some(version))
    }?;
    let resolved_ver = ver_entry
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(version)
        .to_string();
    let default_opt = ver_entry
        .pointer("/schema/openAPIV3Schema/properties/status")
        .and_then(materialize_schema_default)
        .filter(|val| !super::remediate::is_recursively_empty_value(val));
    Some((resolved_ver, default_opt))
}

fn materialize_schema_default(schema: &Value) -> Option<Value> {
    let default_val = schema.get("default")?;
    let mut val = default_val.clone();
    apply_schema_defaults(&mut val, schema);
    Some(val)
}

fn apply_schema_defaults(val: &mut Value, schema: &Value) {
    if val.is_null() {
        let nullable = schema
            .get("nullable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !nullable
            && let Some(def) = schema.get("default")
            && !def.is_null()
        {
            *val = def.clone();
        }
    }
    match val {
        Value::Object(obj) => {
            let props = schema.get("properties").and_then(Value::as_object);
            if let Some(props) = props {
                for (prop_name, prop_schema) in props {
                    if let Some(existing) = obj.get_mut(prop_name) {
                        apply_schema_defaults(existing, prop_schema);
                    } else if let Some(prop_def) = prop_schema.get("default") {
                        let mut child = prop_def.clone();
                        apply_schema_defaults(&mut child, prop_schema);
                        obj.insert(prop_name.clone(), child);
                    }
                }
            }
            if let Some(addl) = schema.get("additionalProperties").filter(|v| v.is_object()) {
                for (k, v) in obj.iter_mut() {
                    if props.is_none_or(|p| !p.contains_key(k)) {
                        apply_schema_defaults(v, addl);
                    }
                }
            }
        }
        Value::Array(arr) => {
            if let Some(items_schema) = schema.get("items").filter(|v| v.is_object()) {
                for elem in arr.iter_mut() {
                    apply_schema_defaults(elem, items_schema);
                }
            }
        }
        _ => {}
    }
}

fn normalize_crd_conversion(
    name: &str,
    val: &mut Value,
    requested_versions: &BTreeSet<&str>,
) -> Result<(), PortError> {
    if val
        .pointer("/spec/conversion/strategy")
        .and_then(Value::as_str)
        != Some("Webhook")
    {
        return Ok(());
    }
    let mut storage_versions: BTreeSet<String> = BTreeSet::new();
    for v in val
        .pointer("/spec/versions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if v.get("storage").and_then(Value::as_bool).unwrap_or(false)
            && let Some(ver) = v.get("name").and_then(Value::as_str)
            && !ver.is_empty()
        {
            storage_versions.insert(ver.to_string());
        }
    }
    let single_version_safe = requested_versions.len() <= 1
        && (storage_versions.is_empty()
            || (storage_versions.len() == 1
                && requested_versions
                    .iter()
                    .all(|v| storage_versions.contains(*v))));
    if single_version_safe {
        let storage_ver = storage_versions.iter().next().cloned();
        if let Some(spec) = val.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert("conversion".into(), json!({ "strategy": "None" }));
            if let Some(ref keep_ver) = storage_ver
                && let Some(versions) = spec.get_mut("versions").and_then(Value::as_array_mut)
            {
                for v in versions.iter_mut() {
                    if let Some(obj) = v.as_object_mut()
                        && obj.get("name").and_then(Value::as_str) != Some(keep_ver.as_str())
                    {
                        obj.insert("served".into(), Value::Bool(false));
                    }
                }
            }
        }
        if let Some(keep_ver) = storage_ver
            && let Some(root) = val.as_object_mut()
        {
            match root.get_mut("status").and_then(Value::as_object_mut) {
                Some(status) => {
                    status.insert("storedVersions".into(), json!([keep_ver]));
                }
                None => {
                    root.insert("status".into(), json!({ "storedVersions": [keep_ver] }));
                }
            }
        }
        return Ok(());
    }
    Err(PortError::Sandbox(SandboxError::InvalidManifest(format!(
        "CRD `{name}` uses conversion strategy `Webhook` across multiple versions (requested={requested_versions:?}, storage={storage_versions:?}), which cannot execute in the air-gapped scratch control plane"
    ))))
}

fn scope_fingerprint(scoped: &BTreeMap<GvrSelector, ResourceScope>) -> String {
    let mut h = DeterministicHasher::new();
    for (gvr, scope) in scoped {
        if is_noise_gvr(gvr) {
            continue;
        }
        h.write_str(&gvr.group);
        h.write_str(&gvr.version);
        h.write_str(&gvr.resource);
        match scope {
            ResourceScope::Cluster => h.write_delimited(&[1]),
            ResourceScope::Namespaces(ns_set) => {
                h.write_delimited(&[2]);
                h.write_usize(ns_set.len());
                for ns in ns_set {
                    h.write_str(ns);
                }
            }
        }
    }
    h.finish_hex()
}

fn version_maps_differ(
    a: &BTreeMap<ObjectKey, ObjectVersionSample>,
    b: &BTreeMap<ObjectKey, ObjectVersionSample>,
) -> bool {
    a.len() != b.len()
        || b.iter().any(|(k, curr)| {
            a.get(k)
                .is_none_or(|prev| prev.resource_version != curr.resource_version)
        })
}
