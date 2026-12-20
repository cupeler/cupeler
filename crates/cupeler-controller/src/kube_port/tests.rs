//! Comprehensive unit tests for [`KubeClusterPort`] and an end-to-end
//! `reconcile_cupel` integration test pairing live [`KubeClusterPort`] with live
//! [`KubeSandboxBackend`] against mock host and scratch Kubernetes API servers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use cupeler_core::discovery::{DiscoveredFootprint, ResourceScope};
use cupeler_sandbox::kube_backend::{KubeSandboxBackend, KubeSandboxConfig, ScratchClientFactory};
use cupeler_sandbox::manifests::SCRATCH_APISERVER_POD_NAME;
use cupeler_types::{
    AssayMode, Cupel, CupelPhase, CupelSpec, CupelStatus, GvrSelector, ObjectKey, StatusStripRule,
    TargetRef,
};
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::client::Body;
use serde_json::{Value, json};
use tokio::runtime::Handle;
use tower::service_fn;

use super::{
    ClockFn, KubeClusterPort, KubeClusterPortConfig, MIN_OBSERVATION_FRAMES, map_kube_error,
};
use crate::port::{
    CIRCUIT_BROKEN_ANNOTATION, CIRCUIT_BROKEN_BY_ANNOTATION, ClusterPort, DEFAULT_PAUSE_ANNOTATION,
    FENCE_PLAN_ANNOTATION, FENCED_BY_ANNOTATION, ObjectPreconditions,
    PRE_FENCE_REPLICAS_ANNOTATION, PortError, ScrubTargetGuard, TargetExpectedRevision,
};
use crate::reconciler::{FINALIZER_NAME, ReconcileOutcome, reconcile_cupel};

type JsonResult = (StatusCode, Value);

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    query: Option<String>,
    impersonate_user: Option<String>,
    impersonate_groups: Vec<String>,
}

struct MockClusterState {
    next_rv: u64,
    cupels: BTreeMap<(String, String), Value>,
    deployments: BTreeMap<(String, String), Value>,
    replicasets: BTreeMap<(String, String), Value>,
    pods: BTreeMap<(String, String), Value>,
    namespaces: BTreeMap<String, Value>,
    network_policies: BTreeMap<(String, String), Value>,
    services: BTreeMap<(String, String), Value>,
    secrets: BTreeMap<(String, String), Value>,
    cluster_roles: BTreeMap<String, Value>,
    cluster_role_bindings: BTreeMap<String, Value>,
    roles: BTreeMap<(String, String), Value>,
    role_bindings: BTreeMap<(String, String), Value>,
    crds: BTreeMap<String, Value>,
    widgets: BTreeMap<(String, String), Value>,
    configmaps: BTreeMap<(String, String), Value>,
    leases: BTreeMap<(String, String), Value>,
    api_v1_resources: Vec<Value>,
    api_groups: Vec<Value>,
    group_resources: BTreeMap<String, JsonResult>,
    injected_errors: BTreeMap<(String, String), JsonResult>,
    widget_status_subresource_404: bool,
    requests: Vec<RecordedRequest>,
    next_pod_uid: u64,
    paginate_widgets: bool,
    fail_widget_list_page_2: bool,
    force_replace_conflict: bool,
}

impl MockClusterState {
    fn new() -> Self {
        Self {
            next_rv: 1,
            cupels: BTreeMap::new(),
            deployments: BTreeMap::new(),
            replicasets: BTreeMap::new(),
            pods: BTreeMap::new(),
            namespaces: BTreeMap::new(),
            network_policies: BTreeMap::new(),
            services: BTreeMap::new(),
            secrets: BTreeMap::new(),
            cluster_roles: BTreeMap::new(),
            cluster_role_bindings: BTreeMap::new(),
            roles: BTreeMap::new(),
            role_bindings: BTreeMap::new(),
            crds: BTreeMap::new(),
            widgets: BTreeMap::new(),
            configmaps: BTreeMap::new(),
            leases: BTreeMap::new(),
            api_v1_resources: vec![
                json!({"name": "services", "namespaced": true, "kind": "Service", "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}),
                json!({"name": "services/status", "namespaced": true, "kind": "Service", "verbs": ["get", "update", "patch"]}),
                json!({"name": "configmaps", "namespaced": true, "kind": "ConfigMap", "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}),
                json!({"name": "bindings", "namespaced": true, "kind": "Binding", "verbs": ["create"]}),
                json!({"name": "namespaces", "namespaced": false, "kind": "Namespace", "verbs": ["get", "list", "watch"]}),
            ],
            api_groups: vec![
                json!({
                    "name": "example.org",
                    "preferredVersion": {"groupVersion": "example.org/v1", "version": "v1"},
                    "versions": [
                        {"groupVersion": "example.org/v1", "version": "v1"},
                        {"groupVersion": "example.org/v1alpha2", "version": "v1alpha2"}
                    ]
                }),
                json!({
                    "name": "metrics.k8s.io",
                    "preferredVersion": {"groupVersion": "metrics.k8s.io/v1beta1", "version": "v1beta1"},
                    "versions": [{"groupVersion": "metrics.k8s.io/v1beta1", "version": "v1beta1"}]
                }),
            ],
            group_resources: BTreeMap::from([
                (
                    "/apis/example.org/v1".into(),
                    (
                        StatusCode::OK,
                        json!({
                            "kind": "APIResourceList",
                            "apiVersion": "v1",
                            "groupVersion": "example.org/v1",
                            "resources": [
                                {"name": "widgets", "namespaced": true, "kind": "Widget", "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
                                {"name": "widgets/status", "namespaced": true, "kind": "Widget", "verbs": ["get", "update", "patch"]}
                            ]
                        }),
                    ),
                ),
                (
                    "/apis/example.org/v1alpha2".into(),
                    (
                        StatusCode::OK,
                        json!({
                            "kind": "APIResourceList",
                            "apiVersion": "v1",
                            "groupVersion": "example.org/v1alpha2",
                            "resources": [
                                {"name": "tcproutes", "namespaced": true, "kind": "TCPRoute", "verbs": ["get", "list", "watch"]},
                                {"name": "widgets", "namespaced": true, "kind": "WidgetV1Alpha2", "verbs": ["get"]}
                            ]
                        }),
                    ),
                ),
                (
                    "/apis/metrics.k8s.io/v1beta1".into(),
                    status_err(503, "ServiceUnavailable", "metrics unavailable"),
                ),
            ]),
            injected_errors: BTreeMap::new(),
            widget_status_subresource_404: false,
            requests: Vec::new(),
            next_pod_uid: 1,
            paginate_widgets: false,
            fail_widget_list_page_2: false,
            force_replace_conflict: false,
        }
    }

    fn bump_rv(&mut self) -> String {
        self.next_rv += 1;
        self.next_rv.to_string()
    }
}

fn json_response(status: StatusCode, body: &Value) -> Response<Body> {
    let bytes = serde_json::to_vec(body).expect("json");
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(bytes))
        .expect("response")
}

fn status_err(code: u16, reason: &str, msg: &str) -> JsonResult {
    (
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": reason,
            "message": msg,
            "code": code
        }),
    )
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

fn merge_annotations(target: &mut Value, patch: &Value) {
    if let Some(patch_anns) = patch
        .pointer("/metadata/annotations")
        .and_then(Value::as_object)
    {
        let meta = target
            .as_object_mut()
            .expect("obj")
            .entry("metadata")
            .or_insert_with(|| json!({}));
        let anns = meta
            .as_object_mut()
            .expect("meta")
            .entry("annotations")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("anns");
        for (k, v) in patch_anns {
            if v.is_null() {
                anns.remove(k);
            } else {
                anns.insert(k.clone(), v.clone());
            }
        }
    }
}

fn apply_merge_patch(target: &mut Value, patch: &Value) {
    if let Value::Object(patch_map) = patch {
        if !target.is_object() {
            *target = json!({});
        }
        let target_map = target.as_object_mut().expect("object");
        for (k, v) in patch_map {
            if v.is_null() {
                target_map.remove(k);
            } else if v.is_object() {
                let entry = target_map.entry(k.clone()).or_insert_with(|| json!({}));
                apply_merge_patch(entry, v);
            } else {
                target_map.insert(k.clone(), v.clone());
            }
        }
    } else {
        *target = patch.clone();
    }
}

fn make_client(state: Arc<Mutex<MockClusterState>>, handle: &Handle) -> kube::Client {
    let _guard = handle.enter();
    let svc = service_fn(move |req: Request<Body>| {
        let state = Arc::clone(&state);
        async move {
            let method = req.method().to_string();
            let path = req.uri().path().to_string();
            let query = req.uri().query().map(str::to_string);
            let impersonate_user = req
                .headers()
                .get("impersonate-user")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let impersonate_groups: Vec<String> = req
                .headers()
                .get_all("impersonate-group")
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_string))
                .collect();
            let body_bytes: Bytes = req.into_body().collect().await.expect("collect").to_bytes();

            let mut st = state.lock().expect("lock");
            st.requests.push(RecordedRequest {
                method: method.clone(),
                path: path.clone(),
                query: query.clone(),
                impersonate_user: impersonate_user.clone(),
                impersonate_groups: impersonate_groups.clone(),
            });
            if let Some(err) = st.injected_errors.get(&(method.clone(), path.clone())) {
                let (code, body) = err.clone();
                return Ok::<_, std::convert::Infallible>(json_response(code, &body));
            }
            let (code, val) = route_cluster(&mut st, &method, &path, query.as_deref(), &body_bytes);
            Ok::<_, std::convert::Infallible>(json_response(code, &val))
        }
    });
    kube::Client::new(svc, "apps")
}

fn route_list_paginated(
    items: Vec<Value>,
    kind: &str,
    api_version: &str,
    query: Option<&str>,
    paginate: bool,
    fail_page_2: bool,
) -> JsonResult {
    if paginate && items.len() > 1 {
        let cont = query_param(query, "continue");
        if cont.is_none() {
            return (
                StatusCode::OK,
                json!({
                    "apiVersion": api_version,
                    "kind": kind,
                    "metadata": {"continue": "page-2"},
                    "items": [items[0].clone()]
                }),
            );
        }
        if fail_page_2 {
            return status_err(404, "NotFound", "continue token expired");
        }
        return (
            StatusCode::OK,
            json!({
                "apiVersion": api_version,
                "kind": kind,
                "metadata": {},
                "items": items[1..].to_vec()
            }),
        );
    }
    (
        StatusCode::OK,
        json!({"apiVersion": api_version, "kind": kind, "items": items}),
    )
}

fn handle_delete_with_preconditions(
    map: &mut BTreeMap<(String, String), Value>,
    ns: &str,
    name: &str,
    body: &[u8],
    bump_rv: String,
) -> JsonResult {
    let key = (ns.to_string(), name.to_string());
    let Some(existing) = map.get(&key).cloned() else {
        return status_err(404, "NotFound", "object not found");
    };
    if !body.is_empty()
        && let Ok(dp) = serde_json::from_slice::<Value>(body)
    {
        if let Some(exp_uid) = dp.pointer("/preconditions/uid").and_then(Value::as_str)
            && existing.pointer("/metadata/uid").and_then(Value::as_str) != Some(exp_uid)
        {
            return status_err(412, "Conflict", "uid precondition failed");
        }
        if let Some(exp_rv) = dp
            .pointer("/preconditions/resourceVersion")
            .and_then(Value::as_str)
            && existing
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str)
                != Some(exp_rv)
        {
            return status_err(412, "Conflict", "rv precondition failed");
        }
    }
    let has_finalizers = existing
        .pointer("/metadata/finalizers")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if has_finalizers {
        let obj = map.get_mut(&key).expect("exists");
        obj["metadata"]["deletionTimestamp"] = json!("2026-12-19T12:00:00Z");
        obj["metadata"]["resourceVersion"] = json!(bump_rv);
        (StatusCode::OK, obj.clone())
    } else {
        map.remove(&key);
        (
            StatusCode::OK,
            json!({"kind": "Status", "apiVersion": "v1", "status": "Success"}),
        )
    }
}

fn route_cluster(
    st: &mut MockClusterState,
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
) -> JsonResult {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method, parts.as_slice()) {
        // API discovery
        ("GET", ["api", "v1"]) => (
            StatusCode::OK,
            json!({
                "kind": "APIResourceList",
                "groupVersion": "v1",
                "resources": st.api_v1_resources
            }),
        ),
        ("GET", ["apis"]) => (
            StatusCode::OK,
            json!({
                "kind": "APIGroupList",
                "apiVersion": "v1",
                "groups": st.api_groups
            }),
        ),
        ("GET", ["apis", _group, _version]) => st
            .group_resources
            .get(path)
            .cloned()
            .unwrap_or_else(|| status_err(404, "NotFound", path)),

        // Cupels
        (
            "GET",
            [
                "apis",
                "cupeler.org",
                "v1alpha1",
                "namespaces",
                ns,
                "cupels",
                name,
            ],
        ) => match st.cupels.get(&((*ns).into(), (*name).into())) {
            Some(v) => (StatusCode::OK, v.clone()),
            None => status_err(404, "NotFound", "cupel not found"),
        },
        (
            "PATCH",
            [
                "apis",
                "cupeler.org",
                "v1alpha1",
                "namespaces",
                ns,
                "cupels",
                name,
            ],
        ) => {
            let patch: Value = serde_json::from_slice(body).expect("patch json");
            let key = ((*ns).into(), (*name).into());
            let Some(cur) = st.cupels.get(&key).cloned() else {
                return status_err(404, "NotFound", "cupel not found");
            };
            if let Some(exp_rv) = patch
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str)
                && cur
                    .pointer("/metadata/resourceVersion")
                    .and_then(Value::as_str)
                    != Some(exp_rv)
            {
                return status_err(409, "Conflict", "cupel rv mismatch");
            }
            let next_rv = st.bump_rv();
            let obj = st.cupels.get_mut(&key).expect("cupel");
            if let Some(fins) = patch.pointer("/metadata/finalizers") {
                if fins.is_null() {
                    obj["metadata"]
                        .as_object_mut()
                        .expect("m")
                        .remove("finalizers");
                } else {
                    obj["metadata"]["finalizers"] = fins.clone();
                }
            }
            obj["metadata"]["resourceVersion"] = json!(next_rv);
            (StatusCode::OK, obj.clone())
        }
        (
            "PUT",
            [
                "apis",
                "cupeler.org",
                "v1alpha1",
                "namespaces",
                ns,
                "cupels",
                name,
                "status",
            ],
        ) => {
            let incoming: Value = serde_json::from_slice(body).expect("status replace");
            let key = ((*ns).into(), (*name).into());
            let Some(cur) = st.cupels.get(&key).cloned() else {
                return status_err(404, "NotFound", "cupel not found");
            };
            if st.force_replace_conflict {
                return status_err(409, "Conflict", "forced status conflict");
            }
            let exp_rv = incoming
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            let cur_rv = cur
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            if exp_rv.is_some() && exp_rv != cur_rv {
                return status_err(409, "Conflict", "status rv mismatch");
            }
            let next_rv = st.bump_rv();
            let obj = st.cupels.get_mut(&key).expect("cupel");
            obj["status"] = incoming.get("status").cloned().unwrap_or(Value::Null);
            obj["metadata"]["resourceVersion"] = json!(next_rv);
            (StatusCode::OK, obj.clone())
        }

        // Deployments
        ("GET", ["apis", "apps", "v1", "namespaces", ns, "deployments", name]) => {
            match st.deployments.get(&((*ns).into(), (*name).into())) {
                Some(v) => (StatusCode::OK, v.clone()),
                None => status_err(404, "NotFound", "deployment not found"),
            }
        }
        ("PUT", ["apis", "apps", "v1", "namespaces", ns, "deployments", name]) => {
            let mut incoming: Value = serde_json::from_slice(body).expect("dep json");
            let key = ((*ns).into(), (*name).into());
            let Some(cur) = st.deployments.get(&key).cloned() else {
                return status_err(404, "NotFound", "deployment not found");
            };
            if st.force_replace_conflict {
                return status_err(409, "Conflict", "forced deploy conflict");
            }
            let exp_rv = incoming
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            let cur_rv = cur
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            if exp_rv.is_some() && exp_rv != cur_rv {
                return status_err(409, "Conflict", "dep rv mismatch");
            }
            let next_rv = st.bump_rv();
            let prev_gen = cur
                .pointer("/metadata/generation")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let spec_changed = incoming.get("spec") != cur.get("spec");
            let anns_changed =
                incoming.pointer("/metadata/annotations") != cur.pointer("/metadata/annotations");
            incoming["metadata"]["resourceVersion"] = json!(next_rv);
            incoming["metadata"]["generation"] = json!(if spec_changed || anns_changed {
                prev_gen + 1
            } else {
                prev_gen
            });
            st.deployments.insert(key, incoming.clone());
            (StatusCode::OK, incoming)
        }
        ("PATCH", ["apis", "apps", "v1", "namespaces", ns, "deployments", name]) => {
            let patch: Value = serde_json::from_slice(body).expect("dep patch json");
            let key = ((*ns).into(), (*name).into());
            let Some(mut cur) = st.deployments.get(&key).cloned() else {
                return status_err(404, "NotFound", "deployment not found");
            };
            if st.force_replace_conflict {
                return status_err(409, "Conflict", "forced deploy conflict");
            }
            let exp_rv = patch
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            let cur_rv = cur
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            if exp_rv.is_some() && exp_rv != cur_rv {
                return status_err(409, "Conflict", "dep rv mismatch");
            }
            let prev_spec = cur.get("spec").cloned();
            let prev_anns = cur.pointer("/metadata/annotations").cloned();
            let prev_gen = cur
                .pointer("/metadata/generation")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            apply_merge_patch(&mut cur, &patch);
            let next_rv = st.bump_rv();
            let spec_changed = cur.get("spec") != prev_spec.as_ref();
            let anns_changed = cur.pointer("/metadata/annotations") != prev_anns.as_ref();
            cur["metadata"]["resourceVersion"] = json!(next_rv);
            cur["metadata"]["generation"] = json!(if spec_changed || anns_changed {
                prev_gen + 1
            } else {
                prev_gen
            });
            st.deployments.insert(key, cur.clone());
            (StatusCode::OK, cur)
        }

        // ReplicaSets & Pods
        ("GET", ["apis", "apps", "v1", "namespaces", ns, "replicasets"]) => {
            let items: Vec<Value> = st
                .replicasets
                .iter()
                .filter(|((n, _), _)| n == *ns)
                .map(|(_, v)| v.clone())
                .collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "apps/v1", "kind": "ReplicaSetList", "items": items}),
            )
        }
        ("GET", ["api", "v1", "namespaces", ns, "pods"]) => {
            let items: Vec<Value> = st
                .pods
                .iter()
                .filter(|((n, _), _)| n == *ns)
                .map(|(_, v)| v.clone())
                .collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "v1", "kind": "PodList", "items": items}),
            )
        }
        ("POST", ["api", "v1", "namespaces", ns, "pods"]) => {
            let mut v: Value = serde_json::from_slice(body).expect("pod json");
            let name = v["metadata"]["name"].as_str().expect("name").to_string();
            if v.pointer("/metadata/uid").is_none() {
                v["metadata"]["uid"] = json!(format!("pod-uid-{}", st.next_pod_uid));
                st.next_pod_uid += 1;
            }
            if v.get("status").is_none() {
                v["status"] = json!({"phase": "Pending"});
            }
            st.pods.insert(((*ns).into(), name), v.clone());
            (StatusCode::CREATED, v)
        }
        ("GET", ["api", "v1", "namespaces", ns, "pods", name]) => {
            match st.pods.get(&((*ns).into(), (*name).into())) {
                Some(v) => (StatusCode::OK, v.clone()),
                None => status_err(404, "NotFound", "pod not found"),
            }
        }

        // Namespaces
        ("GET", ["api", "v1", "namespaces"]) => {
            let label_sel = query_param(query, "labelSelector");
            let filter_managed = label_sel.as_deref().is_some_and(|s| {
                s == "cupeler.org/managed-by=cupeler" || s == "cupeler.org%2Fmanaged-by%3Dcupeler"
            });
            let items: Vec<Value> = st
                .namespaces
                .values()
                .filter(|v| {
                    if !filter_managed {
                        return true;
                    }
                    v.pointer("/metadata/labels/cupeler.org~1managed-by")
                        .and_then(Value::as_str)
                        == Some("cupeler")
                })
                .cloned()
                .collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "v1", "kind": "NamespaceList", "items": items}),
            )
        }
        ("POST", ["api", "v1", "namespaces"]) => {
            let v: Value = serde_json::from_slice(body).expect("ns json");
            let name = v["metadata"]["name"].as_str().expect("name").to_string();
            st.namespaces.insert(name, v.clone());
            (StatusCode::CREATED, v)
        }
        ("GET", ["api", "v1", "namespaces", name]) => match st.namespaces.get(*name) {
            Some(v) => (StatusCode::OK, v.clone()),
            None => status_err(404, "NotFound", "ns not found"),
        },
        ("PATCH", ["api", "v1", "namespaces", name]) => {
            let patch: Value = serde_json::from_slice(body).expect("patch");
            let Some(ns) = st.namespaces.get_mut(*name) else {
                return status_err(404, "NotFound", "ns not found");
            };
            merge_annotations(ns, &patch);
            (StatusCode::OK, ns.clone())
        }
        ("DELETE", ["api", "v1", "namespaces", name]) => {
            if st.namespaces.remove(*name).is_some() {
                st.network_policies.retain(|(ns, _), _| ns != *name);
                st.services.retain(|(ns, _), _| ns != *name);
                st.secrets.retain(|(ns, _), _| ns != *name);
                st.pods.retain(|(ns, _), _| ns != *name);
                (
                    StatusCode::OK,
                    json!({"kind": "Status", "apiVersion": "v1", "status": "Success"}),
                )
            } else {
                status_err(404, "NotFound", "ns not found")
            }
        }

        // Sandbox infrastructure (NetworkPolicies, Secrets)
        (
            "POST",
            [
                "apis",
                "networking.k8s.io",
                "v1",
                "namespaces",
                ns,
                "networkpolicies",
            ],
        ) => {
            let v: Value = serde_json::from_slice(body).expect("np");
            let name = v["metadata"]["name"].as_str().expect("name").to_string();
            st.network_policies.insert(((*ns).into(), name), v.clone());
            (StatusCode::CREATED, v)
        }
        ("POST", ["api", "v1", "namespaces", ns, "secrets"]) => {
            let v: Value = serde_json::from_slice(body).expect("sec");
            let name = v["metadata"]["name"].as_str().expect("name").to_string();
            st.secrets.insert(((*ns).into(), name), v.clone());
            (StatusCode::CREATED, v)
        }
        ("GET", ["api", "v1", "namespaces", ns, "secrets", name]) => {
            match st.secrets.get(&((*ns).into(), (*name).into())) {
                Some(v) => (StatusCode::OK, v.clone()),
                None => status_err(404, "NotFound", "secret not found"),
            }
        }

        // RBAC
        (
            "GET",
            [
                "apis",
                "rbac.authorization.k8s.io",
                "v1",
                "clusterrolebindings",
            ],
        ) => {
            let items: Vec<Value> = st.cluster_role_bindings.values().cloned().collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBindingList", "items": items}),
            )
        }
        (
            "GET",
            [
                "apis",
                "rbac.authorization.k8s.io",
                "v1",
                "clusterroles",
                name,
            ],
        ) => match st.cluster_roles.get(*name) {
            Some(v) => (StatusCode::OK, v.clone()),
            None => status_err(404, "NotFound", "clusterrole not found"),
        },
        ("GET", ["apis", "rbac.authorization.k8s.io", "v1", "rolebindings"]) => {
            let items: Vec<Value> = st.role_bindings.values().cloned().collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBindingList", "items": items}),
            )
        }
        (
            "GET",
            [
                "apis",
                "rbac.authorization.k8s.io",
                "v1",
                "namespaces",
                ns,
                "roles",
                name,
            ],
        ) => match st.roles.get(&((*ns).into(), (*name).into())) {
            Some(v) => (StatusCode::OK, v.clone()),
            None => status_err(404, "NotFound", "role not found"),
        },

        // CRDs
        (
            "GET",
            [
                "apis",
                "apiextensions.k8s.io",
                "v1",
                "customresourcedefinitions",
                name,
            ],
        ) => match st.crds.get(*name) {
            Some(v) => (StatusCode::OK, v.clone()),
            None => status_err(404, "NotFound", "crd not found"),
        },

        // Services
        ("POST", ["api", "v1", "namespaces", ns, "services"]) => {
            let mut v: Value = serde_json::from_slice(body).expect("svc");
            let name = v["metadata"]["name"].as_str().expect("name").to_string();
            v["spec"]["clusterIP"] = json!("10.96.42.17");
            st.services.insert(((*ns).into(), name), v.clone());
            (StatusCode::CREATED, v)
        }
        ("GET", ["api", "v1", "services"]) => {
            let items: Vec<Value> = st.services.values().cloned().collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "v1", "kind": "ServiceList", "items": items}),
            )
        }
        ("GET", ["api", "v1", "namespaces", ns, "services"]) => {
            let items: Vec<Value> = st
                .services
                .iter()
                .filter(|((n, _), _)| n == *ns)
                .map(|(_, v)| v.clone())
                .collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "v1", "kind": "ServiceList", "items": items}),
            )
        }
        ("GET", ["api", "v1", "namespaces", ns, "services", name]) => {
            match st.services.get(&((*ns).into(), (*name).into())) {
                Some(v) => (StatusCode::OK, v.clone()),
                None => status_err(404, "NotFound", "svc not found"),
            }
        }
        ("DELETE", ["api", "v1", "namespaces", ns, "services", name]) => {
            let rv = st.bump_rv();
            handle_delete_with_preconditions(&mut st.services, ns, name, body, rv)
        }

        // ConfigMaps
        ("GET", ["api", "v1", "configmaps"]) => {
            let items: Vec<Value> = st.configmaps.values().cloned().collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "v1", "kind": "ConfigMapList", "items": items}),
            )
        }
        ("GET", ["api", "v1", "namespaces", ns, "configmaps"]) => {
            let items: Vec<Value> = st
                .configmaps
                .iter()
                .filter(|((n, _), _)| n == *ns)
                .map(|(_, v)| v.clone())
                .collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "v1", "kind": "ConfigMapList", "items": items}),
            )
        }

        // Leases
        (
            "GET",
            [
                "apis",
                "coordination.k8s.io",
                "v1",
                "namespaces",
                ns,
                "leases",
            ],
        ) => {
            let items: Vec<Value> = st
                .leases
                .iter()
                .filter(|((n, _), _)| n == *ns)
                .map(|(_, v)| v.clone())
                .collect();
            (
                StatusCode::OK,
                json!({"apiVersion": "coordination.k8s.io/v1", "kind": "LeaseList", "items": items}),
            )
        }

        // Widgets (custom resource)
        ("GET", ["apis", "example.org", "v1", "widgets"]) => {
            let items: Vec<Value> = st.widgets.values().cloned().collect();
            route_list_paginated(
                items,
                "WidgetList",
                "example.org/v1",
                query,
                st.paginate_widgets,
                st.fail_widget_list_page_2,
            )
        }
        ("GET", ["apis", "example.org", "v1", "namespaces", ns, "widgets"]) => {
            let items: Vec<Value> = st
                .widgets
                .iter()
                .filter(|((n, _), _)| n == *ns)
                .map(|(_, v)| v.clone())
                .collect();
            route_list_paginated(
                items,
                "WidgetList",
                "example.org/v1",
                query,
                st.paginate_widgets,
                st.fail_widget_list_page_2,
            )
        }
        (
            "GET",
            [
                "apis",
                "example.org",
                "v1",
                "namespaces",
                ns,
                "widgets",
                name,
            ],
        ) => match st.widgets.get(&((*ns).into(), (*name).into())) {
            Some(v) => (StatusCode::OK, v.clone()),
            None => status_err(404, "NotFound", "widget not found"),
        },
        (
            "PUT",
            [
                "apis",
                "example.org",
                "v1",
                "namespaces",
                ns,
                "widgets",
                name,
                "status",
            ],
        ) => {
            if st.widget_status_subresource_404 {
                return status_err(404, "NotFound", "status subresource absent");
            }
            let incoming: Value = serde_json::from_slice(body).expect("widget status");
            let key = ((*ns).into(), (*name).into());
            let Some(cur) = st.widgets.get(&key).cloned() else {
                return status_err(404, "NotFound", "widget not found");
            };
            let next_rv = st.bump_rv();
            let obj = st.widgets.get_mut(&key).expect("widget");
            if cur.get("status").is_some() || incoming.get("status").is_some() {
                match incoming.get("status") {
                    Some(s) => obj["status"] = s.clone(),
                    None => {
                        obj.as_object_mut().expect("obj").remove("status");
                    }
                }
            }
            obj["metadata"]["resourceVersion"] = json!(next_rv);
            (StatusCode::OK, obj.clone())
        }
        (
            "PUT",
            [
                "apis",
                "example.org",
                "v1",
                "namespaces",
                ns,
                "widgets",
                name,
            ],
        ) => {
            let mut incoming: Value = serde_json::from_slice(body).expect("widget put");
            let key = ((*ns).into(), (*name).into());
            if !st.widgets.contains_key(&key) {
                return status_err(404, "NotFound", "widget not found");
            }
            let next_rv = st.bump_rv();
            incoming["metadata"]["resourceVersion"] = json!(next_rv);
            st.widgets.insert(key, incoming.clone());
            (StatusCode::OK, incoming)
        }
        (
            "PATCH",
            [
                "apis",
                "example.org",
                "v1",
                "namespaces",
                ns,
                "widgets",
                name,
                "status",
            ],
        ) => {
            if st.widget_status_subresource_404 {
                return status_err(404, "NotFound", "status subresource absent");
            }
            let patch: Value = serde_json::from_slice(body).expect("widget status patch");
            let key = ((*ns).into(), (*name).into());
            let Some(mut cur) = st.widgets.get(&key).cloned() else {
                return status_err(404, "NotFound", "widget not found");
            };
            let exp_rv = patch
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            let cur_rv = cur
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            if exp_rv.is_some() && exp_rv != cur_rv {
                return status_err(409, "Conflict", "widget status rv mismatch");
            }
            if let Some(status_patch) = patch.get("status") {
                if status_patch.is_null() {
                    cur.as_object_mut().expect("obj").remove("status");
                } else {
                    let entry = cur
                        .as_object_mut()
                        .expect("obj")
                        .entry("status")
                        .or_insert_with(|| json!({}));
                    apply_merge_patch(entry, status_patch);
                    if entry.as_object().is_some_and(serde_json::Map::is_empty) {
                        cur.as_object_mut().expect("obj").remove("status");
                    }
                }
            }
            let next_rv = st.bump_rv();
            cur["metadata"]["resourceVersion"] = json!(next_rv);
            st.widgets.insert(key, cur.clone());
            (StatusCode::OK, cur)
        }
        (
            "PATCH",
            [
                "apis",
                "example.org",
                "v1",
                "namespaces",
                ns,
                "widgets",
                name,
            ],
        ) => {
            let patch: Value = serde_json::from_slice(body).expect("widget patch");
            let key = ((*ns).into(), (*name).into());
            let Some(mut cur) = st.widgets.get(&key).cloned() else {
                return status_err(404, "NotFound", "widget not found");
            };
            let exp_rv = patch
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            let cur_rv = cur
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str);
            if exp_rv.is_some() && exp_rv != cur_rv {
                return status_err(409, "Conflict", "widget rv mismatch");
            }
            apply_merge_patch(&mut cur, &patch);
            let next_rv = st.bump_rv();
            cur["metadata"]["resourceVersion"] = json!(next_rv);
            st.widgets.insert(key, cur.clone());
            (StatusCode::OK, cur)
        }
        (
            "DELETE",
            [
                "apis",
                "example.org",
                "v1",
                "namespaces",
                ns,
                "widgets",
                name,
            ],
        ) => {
            let rv = st.bump_rv();
            handle_delete_with_preconditions(&mut st.widgets, ns, name, body, rv)
        }

        _ => status_err(404, "NotFound", &format!("unmocked route {method} {path}")),
    }
}

fn target_ref() -> TargetRef {
    TargetRef {
        api_version: "apps/v1".into(),
        kind: "Deployment".into(),
        name: "demo-op".into(),
        namespace: None,
    }
}

fn seed_demo_deployment(st: &mut MockClusterState) {
    st.namespaces.insert(
        "apps".into(),
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "apps", "uid": "ns-apps", "resourceVersion": "1"}}),
    );
    st.deployments.insert(
        ("apps".into(), "demo-op".into()),
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "demo-op",
                "namespace": "apps",
                "uid": "uid-dep-1",
                "generation": 2,
                "resourceVersion": "10"
            },
            "spec": {
                "replicas": 2,
                "futureK8sField": true,
                "selector": {"matchLabels": {"app": "demo-op"}},
                "template": {
                    "metadata": {
                        "labels": {"app": "demo-op"},
                        "annotations": {"kubectl.kubernetes.io/default-container": "manager"}
                    },
                    "spec": {
                        "serviceAccountName": "demo-sa",
                        "containers": [
                            {"name": "sidecar", "image": "sidecar:v1"},
                            {"name": "manager", "image": "ghcr.io/example/demo-op:v1", "args": ["--leader-elect=true"]}
                        ]
                    }
                }
            },
            "status": {
                "observedGeneration": 2,
                "replicas": 2,
                "updatedReplicas": 2,
                "availableReplicas": 2
            }
        }),
    );
}

fn seed_demo_rbac(st: &mut MockClusterState) {
    st.cluster_roles.insert(
        "demo-cr".into(),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "demo-cr"},
            "rules": [
                {"apiGroups": ["example.org"], "resources": ["widgets"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": ["example.org"], "resources": ["widgets/status"], "verbs": ["get", "update", "patch"]},
                {"apiGroups": [""], "resources": ["services"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}
            ]
        }),
    );
    st.cluster_role_bindings.insert(
        "demo-crb".into(),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "demo-crb"},
            "subjects": [{"kind": "ServiceAccount", "name": "demo-sa", "namespace": "apps"}],
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "demo-cr"}
        }),
    );
    // Dangling ClusterRoleBinding referencing missing Role should be skipped cleanly.
    st.cluster_role_bindings.insert(
        "dangling-crb".into(),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "dangling-crb"},
            "subjects": [{"kind": "Group", "name": "system:serviceaccounts:apps"}],
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "missing-cr"}
        }),
    );
    // Cross-namespace RoleBinding via system:authenticated Group subject.
    st.roles.insert(
        ("other".into(), "cm-reader".into()),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "cm-reader", "namespace": "other"},
            "rules": [
                {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]},
                {"apiGroups": [], "resources": ["ignored"], "verbs": ["get"]}
            ]
        }),
    );
    st.role_bindings.insert(
        ("other".into(), "cm-rb".into()),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "cm-rb", "namespace": "other"},
            "subjects": [{"kind": "Group", "name": "system:authenticated"}],
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "cm-reader"}
        }),
    );
    st.crds.insert(
        "widgets.example.org".into(),
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.example.org"},
            "spec": {
                "group": "example.org",
                "names": {"kind": "Widget", "plural": "widgets", "singular": "widget"},
                "scope": "Namespaced",
                "versions": [{"name": "v1", "served": true, "storage": true}]
            }
        }),
    );
}

#[test]
fn map_kube_error_classifies_http_codes() {
    let mk = |code: u16| {
        kube::Error::Api(Box::new(kube::core::Status {
            metadata: Default::default(),
            status: Some(kube::core::response::StatusSummary::Failure),
            message: "msg".into(),
            reason: "Reason".into(),
            code,
            details: None,
        }))
    };
    assert!(matches!(map_kube_error(mk(404)), PortError::NotFound(_)));
    assert!(matches!(map_kube_error(mk(409)), PortError::Conflict(_)));
    assert!(matches!(map_kube_error(mk(412)), PortError::Conflict(_)));
    assert!(matches!(map_kube_error(mk(401)), PortError::Forbidden(_)));
    assert!(matches!(map_kube_error(mk(403)), PortError::Forbidden(_)));
    assert!(matches!(map_kube_error(mk(400)), PortError::Invalid(_)));
    assert!(matches!(map_kube_error(mk(422)), PortError::Invalid(_)));
    assert!(matches!(map_kube_error(mk(500)), PortError::Transport(_)));
}

#[test]
fn cupel_crud_and_status_replace_enforce_cas_and_clear_none_fields() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let spec: CupelSpec = serde_json::from_value(json!({
        "targetRef": target_ref()
    }))
    .expect("spec");
    let mut cupel = Cupel::new("demo", spec);
    cupel.metadata = ObjectMeta {
        name: Some("demo".into()),
        namespace: Some("apps".into()),
        uid: Some("c-uid-1".into()),
        resource_version: Some("1".into()),
        generation: Some(1),
        ..Default::default()
    };
    cupel.status = Some(CupelStatus {
        phase: CupelPhase::RunningShadow,
        observed_generation: Some(1),
        ..Default::default()
    });
    state.lock().expect("lock").cupels.insert(
        ("apps".into(), "demo".into()),
        serde_json::to_value(&cupel).expect("json"),
    );

    let mut port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );

    assert!(port.get_cupel("apps", "missing").expect("get").is_none());
    let loaded = port.get_cupel("apps", "demo").expect("get").expect("some");
    assert_eq!(loaded.metadata.resource_version.as_deref(), Some("1"));

    // Finalizer patch succeeds, stale RV returns Conflict, empty vec clears finalizers.
    let with_fin = port
        .patch_cupel_finalizers("apps", "demo", Some("1"), vec![FINALIZER_NAME.into()])
        .expect("add fin");
    assert_eq!(
        with_fin.metadata.finalizers.as_deref(),
        Some(&[FINALIZER_NAME.to_string()][..])
    );
    assert!(matches!(
        port.patch_cupel_finalizers("apps", "demo", Some("1"), vec![]),
        Err(PortError::Conflict(_))
    ));
    assert!(matches!(
        port.patch_cupel_finalizers("apps", "demo", Some(""), vec![]),
        Err(PortError::Conflict(_))
    ));
    let cleared = port
        .patch_cupel_finalizers(
            "apps",
            "demo",
            with_fin.metadata.resource_version.as_deref(),
            vec![],
        )
        .expect("clear fin");
    assert!(cleared.metadata.finalizers.is_none());

    // update_cupel_status skips no-op writes, rejects stale RV, and clears Option::None fields via replace_status.
    let cur_rv = cleared.metadata.resource_version.clone();
    let reqs_before = state.lock().expect("lock").requests.len();
    let _ = port
        .update_cupel_status(
            "apps",
            "demo",
            cur_rv.as_deref(),
            cupel.status.clone().unwrap(),
        )
        .expect("noop");
    assert_eq!(
        state.lock().expect("lock").requests.len(),
        reqs_before + 1,
        "identical status should short-circuit after GET"
    );
    assert!(matches!(
        port.update_cupel_status("apps", "demo", Some("999"), CupelStatus::default()),
        Err(PortError::Conflict(_))
    ));
    let updated = port
        .update_cupel_status(
            "apps",
            "demo",
            cur_rv.as_deref(),
            CupelStatus {
                phase: CupelPhase::Converged,
                observed_generation: None,
                ..Default::default()
            },
        )
        .expect("replace status");
    assert_eq!(
        updated.status.as_ref().expect("st").observed_generation,
        None
    );
    assert_eq!(
        updated.status.as_ref().expect("st").phase,
        CupelPhase::Converged
    );
}

#[test]
fn discovery_crds_snapshot_and_observation_frames_work_end_to_end() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        seed_demo_rbac(&mut st);
        // Add wildcard rule to verify 503 aggregated APIService is skipped cleanly.
        st.cluster_roles.get_mut("demo-cr").expect("cr")["rules"]
            .as_array_mut()
            .expect("rules")
            .push(json!({"apiGroups": ["*"], "resources": ["metrics"], "verbs": ["list"]}));
        st.namespaces.insert(
            "other".into(),
            json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "other", "uid": "ns-other", "resourceVersion": "1"}}),
        );
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {
                    "name": "w1",
                    "namespace": "apps",
                    "uid": "w1-uid",
                    "generation": 1,
                    "resourceVersion": "10",
                    "managedFields": [
                        {"manager": "old-mgr", "time": "2026-12-19T00:00:00Z", "fieldsV1": {"f:spec": {}}},
                        {"manager": "sec-mgr", "time": "2026-12-19T01:00:00Z", "fieldsV1": {"f:status": {}}},
                        {"manager": "new-mgr", "time": "2026-12-19T01:00:00.5Z", "fieldsV1": {"f:status": {}}}
                    ]
                }
            }),
        );
        // Omit apiVersion/kind on w2 to match real kube-apiserver List items.
        st.widgets.insert(
            ("apps".into(), "w2".into()),
            json!({
                "metadata": {"name": "w2", "namespace": "apps", "uid": "w2-uid", "generation": 1, "resourceVersion": "11"}
            }),
        );
        st.configmaps.insert(
            ("other".into(), "cm1".into()),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cm1", "namespace": "other", "uid": "cm1-uid", "resourceVersion": "5"}
            }),
        );
        st.leases.insert(
            ("apps".into(), "demo-op-lease".into()),
            json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "demo-op-lease", "namespace": "apps", "uid": "lease-1"}
            }),
        );
        st.paginate_widgets = true;
    }

    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let port = KubeClusterPort::with_clock(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig {
            max_observation_frames: 4,
            ..Default::default()
        },
        clock,
    );

    let info = port.inspect_target("apps", &target_ref()).expect("inspect");
    assert_eq!(info.service_account, "demo-sa");
    assert_eq!(info.container_name, "manager");
    assert_eq!(info.image, "ghcr.io/example/demo-op:v1");
    assert_eq!(
        info.served_versions
            .get(&("example.org".into(), "widgets".into()))
            .map(String::as_str),
        Some("v1")
    );
    assert_eq!(
        info.served_versions
            .get(&("example.org".into(), "tcproutes".into()))
            .map(String::as_str),
        Some("v1alpha2")
    );
    assert!(
        !info
            .non_listable_resources
            .contains(&("example.org".into(), "widgets".into())),
        "preferred version widgets verbs should win over secondary v1alpha2"
    );
    assert!(
        info.non_listable_resources
            .contains(&(String::new(), "bindings".into()))
    );

    // CRD fetching skips built-ins and missing optional CRDs, fetches custom CRD.
    let crd_gvrs = BTreeSet::from([
        GvrSelector::core("v1", "services"),
        GvrSelector::new("example.org", "v1", "widgets"),
        GvrSelector::new("optional.org", "v1", "absent"),
    ]);
    let crds = port.crd_manifests_for_gvrs(&crd_gvrs).expect("crds");
    assert_eq!(crds.len(), 1);
    assert_eq!(
        crds[0].pointer("/metadata/name").and_then(Value::as_str),
        Some("widgets.example.org")
    );

    let widget_gvr = GvrSelector::new("example.org", "v1", "widgets");
    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let mut fp = DiscoveredFootprint::default();
    fp.input_gvrs.insert(widget_gvr.clone());
    fp.input_scopes
        .insert(widget_gvr.clone(), ResourceScope::Cluster);
    fp.input_gvrs.insert(cm_gvr.clone());
    fp.input_scopes
        .insert(cm_gvr, ResourceScope::from_namespace(Some("other")));

    // Namespaced ResourceScope on a cluster-scoped resource (v1/namespaces) must not issue a LIST.
    state.lock().expect("lock").namespaces.insert(
        "dest-empty".into(),
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "dest-empty", "uid": "ns-dest-empty", "resourceVersion": "1"}}),
    );
    state.lock().expect("lock").namespaces.insert(
        "cupeler-assay-misref".into(),
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "cupeler-assay-misref",
                "uid": "ns-misref",
                "labels": {"cupeler.org/managed-by": "cupeler", "cupeler.org/assay-id": "misref"}
            }
        }),
    );
    let mut ns_fp = fp.clone();
    let ns_gvr = GvrSelector::core("v1", "namespaces");
    ns_fp.input_gvrs.insert(ns_gvr.clone());
    ns_fp
        .input_scopes
        .insert(ns_gvr, ResourceScope::from_namespace(Some("apps")));
    let svc_gvr = GvrSelector::core("v1", "services");
    ns_fp.creatable_output_scopes.insert(
        svc_gvr,
        ResourceScope::Namespaces(BTreeSet::from([
            "dest-empty".into(),
            "cupeler-assay-misref".into(),
        ])),
    );

    // Snapshot follows pagination, backfills missing apiVersion/kind, includes target-ns Lease, and fetches real Namespaces.
    let reqs_before_snap = state.lock().expect("lock").requests.len();
    let snap = port.snapshot_cluster(&ns_fp, "apps").expect("snapshot");
    {
        let st = state.lock().expect("lock");
        assert!(
            !st.requests[reqs_before_snap..].iter().any(|r| {
                r.method == "GET"
                    && r.path == "/api/v1/namespaces"
                    && !r
                        .query
                        .as_deref()
                        .is_some_and(|q| q.contains("labelSelector="))
            }),
            "cluster-scoped namespaces with namespaced ResourceScope must not issue unfiltered cluster-wide LIST"
        );
        assert!(
            st.requests[reqs_before_snap..].iter().any(|r| {
                r.method == "GET"
                    && r.path == "/apis/example.org/v1/widgets"
                    && r.query.as_deref().is_some_and(|q| q.contains("limit=500"))
            }),
            "paginated dynamic LIST should request limit=500"
        );
    }
    assert!(
        snap.objects
            .contains_key(&ObjectKey::namespaced(widget_gvr.clone(), "apps", "w1"))
    );
    let w2_key = ObjectKey::namespaced(widget_gvr, "apps", "w2");
    let w2 = snap.objects.get(&w2_key).expect("w2");
    assert_eq!(
        w2.raw.get("apiVersion").and_then(Value::as_str),
        Some("example.org/v1")
    );
    assert_eq!(w2.raw.get("kind").and_then(Value::as_str), Some("Widget"));
    assert!(snap.objects.contains_key(&ObjectKey::namespaced(
        GvrSelector::core("v1", "configmaps"),
        "other",
        "cm1"
    )));
    assert!(snap.objects.contains_key(&ObjectKey::namespaced(
        GvrSelector::new("coordination.k8s.io", "v1", "leases"),
        "apps",
        "demo-op-lease"
    )));
    assert!(snap.objects.contains_key(&ObjectKey::cluster(
        GvrSelector::core("v1", "namespaces"),
        "apps"
    )));
    assert!(snap.objects.contains_key(&ObjectKey::cluster(
        GvrSelector::core("v1", "namespaces"),
        "other"
    )));
    assert!(
        snap.objects.contains_key(&ObjectKey::cluster(
            GvrSelector::core("v1", "namespaces"),
            "dest-empty"
        )),
        "empty creatable output namespace must be seeded"
    );
    assert!(
        !snap.objects.contains_key(&ObjectKey::cluster(
            GvrSelector::core("v1", "namespaces"),
            "cupeler-assay-misref"
        )),
        "misreferenced sandbox namespace must never be seeded"
    );

    // Observation frames record latest-by-time manager, collapse identical middle frames, and respect since_ts.
    let f1 = port
        .observation_frames("apps", &target_ref(), &fp, None)
        .expect("f1");
    assert_eq!(f1.len(), 1);
    assert_eq!(
        f1[0].versions[&ObjectKey::namespaced(
            GvrSelector::new("example.org", "v1", "widgets"),
            "apps",
            "w1"
        )]
            .last_manager
            .as_deref(),
        Some("new-mgr")
    );
    now.store(1_010, Ordering::SeqCst);
    let _ = port
        .observation_frames("apps", &target_ref(), &fp, None)
        .expect("f2");
    now.store(1_040, Ordering::SeqCst);
    let f3 = port
        .observation_frames("apps", &target_ref(), &fp, None)
        .expect("f3");
    assert_eq!(f3.len(), 2, "identical middle frame should collapse");
    assert_eq!(f3[0].timestamp_secs, 1_000);
    assert_eq!(f3[1].timestamp_secs, 1_040);

    // since_ts boundary prevents collapsing across remediation timestamp.
    let f4 = port
        .observation_frames("apps", &target_ref(), &fp, Some(1_030))
        .expect("f4");
    assert_eq!(f4.len(), 2);
    assert_eq!(f4[0].timestamp_secs, 1_040);
    assert_eq!(f4[1].timestamp_secs, 1_040);
}

#[test]
fn workload_status_drain_counting_and_control_mutations_match_contract() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        st.replicasets.insert(
            ("apps".into(), "demo-op-rs1".into()),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "demo-op-rs1",
                    "namespace": "apps",
                    "uid": "rs-uid-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "demo-op", "uid": "uid-dep-1"}]
                }
            }),
        );
        // Active Pod counted, dead Failed Pod ignored.
        st.pods.insert(
            ("apps".into(), "demo-op-p1".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "demo-op-p1",
                    "namespace": "apps",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "demo-op-rs1", "uid": "rs-uid-1"}]
                },
                "status": {"phase": "Running"}
            }),
        );
        st.pods.insert(
            ("apps".into(), "demo-op-evicted".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "demo-op-evicted",
                    "namespace": "apps",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "demo-op-rs1", "uid": "rs-uid-1"}]
                },
                "status": {"phase": "Failed"}
            }),
        );
        // Terminating Pod whose 0-replica ReplicaSet was already GC'd (revisionHistoryLimit: 0).
        st.pods.insert(
            ("apps".into(), "demo-op-term-gc".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "demo-op-term-gc",
                    "namespace": "apps",
                    "labels": {"app": "demo-op"},
                    "deletionTimestamp": "2026-12-19T12:00:00Z",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "demo-op-old-rs", "uid": "rs-uid-gc"}]
                },
                "status": {"phase": "Running"}
            }),
        );
        // Pod owned by a different Deployment's ReplicaSet sharing the same label MUST be ignored.
        st.replicasets.insert(
            ("apps".into(), "other-rs".into()),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "other-rs",
                    "namespace": "apps",
                    "uid": "rs-uid-other",
                    "labels": {"app": "demo-op"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "other-op", "uid": "uid-dep-other"}]
                }
            }),
        );
        st.pods.insert(
            ("apps".into(), "other-p1".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "other-p1",
                    "namespace": "apps",
                    "labels": {"app": "demo-op"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "other-rs", "uid": "rs-uid-other"}]
                },
                "status": {"phase": "Running"}
            }),
        );
    }

    let mut port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );

    let st0 = port
        .target_workload_status("apps", &target_ref())
        .expect("status");
    assert_eq!(
        st0.live_owned_pods,
        Some(2),
        "must count active RS Pod + terminating GC'd-RS Pod while ignoring Failed and foreign-RS Pods"
    );
    {
        let st = state.lock().expect("lock");
        assert!(
            st.requests.iter().any(|r| {
                r.method == "GET"
                    && r.path == "/apis/apps/v1/namespaces/apps/replicasets"
                    && !r
                        .query
                        .as_deref()
                        .is_some_and(|q| q.contains("labelSelector="))
            }),
            "expected unfiltered ReplicaSet LIST on /apis/apps/v1/namespaces/apps/replicasets"
        );
        assert!(
            st.requests.iter().any(|r| {
                r.method == "GET"
                    && r.path == "/api/v1/namespaces/apps/pods"
                    && r.query.as_deref().is_some_and(|q| {
                        q.contains("labelSelector=app%3Ddemo-op")
                            || q.contains("labelSelector=app=demo-op")
                    })
            }),
            "expected labelSelector query on /api/v1/namespaces/apps/pods"
        );
    }
    let rev0 = TargetExpectedRevision::from_status(&st0);

    // Wrong UID/generation rejected.
    assert!(matches!(
        port.apply_target_fence(
            "apps",
            &target_ref(),
            &TargetExpectedRevision::new("wrong", 2),
            DEFAULT_PAUSE_ANNOTATION,
            Some("apps/a"),
            None,
        ),
        Err(PortError::Conflict(_))
    ));

    // Fence saves pre-fence replicas, scales to 0, rejects sibling circuit breaker, marks scrub done, unfences & restarts.
    port.apply_target_fence(
        "apps",
        &target_ref(),
        &rev0,
        DEFAULT_PAUSE_ANNOTATION,
        Some("apps/a"),
        Some(r#"{"actions":[],"scrubCompleted":false,"generation":1,"fencedAtSecs":1000,"targetUid":"uid-dep-1","targetGeneration":3}"#),
    )
    .expect("fence");
    let st_fenced = port
        .target_workload_status("apps", &target_ref())
        .expect("st");
    assert_eq!(st_fenced.spec_replicas, 0);
    assert_eq!(st_fenced.generation, 3);
    assert_eq!(
        st_fenced
            .annotations
            .get(PRE_FENCE_REPLICAS_ANNOTATION)
            .map(String::as_str),
        Some("2")
    );
    assert_eq!(
        st_fenced
            .annotations
            .get(FENCED_BY_ANNOTATION)
            .map(String::as_str),
        Some("apps/a")
    );
    let rev_fenced = TargetExpectedRevision::from_status(&st_fenced);
    // Re-applying fence when already at 0 replicas must omit spec.replicas so generation does not bump.
    port.apply_target_fence(
        "apps",
        &target_ref(),
        &rev_fenced,
        DEFAULT_PAUSE_ANNOTATION,
        Some("apps/a"),
        Some(r#"{"actions":[],"scrubCompleted":false,"generation":1,"fencedAtSecs":1000,"targetUid":"uid-dep-1","targetGeneration":3}"#),
    )
    .expect("idempotent re-fence at zero replicas");
    let st_refenced = port
        .target_workload_status("apps", &target_ref())
        .expect("st");
    assert_eq!(
        st_refenced.generation, 3,
        "fencing an already-zero-replica Deployment must not bump metadata.generation"
    );
    assert!(matches!(
        port.circuit_break_target(
            "apps",
            &target_ref(),
            &rev_fenced,
            DEFAULT_PAUSE_ANNOTATION,
            "apps/b",
            1,
            true,
        ),
        Err(PortError::Conflict(_))
    ));

    // Mismatched owner mark_scrub_completed is a no-op; matching owner marks true.
    port.mark_target_scrub_completed("apps", &target_ref(), Some("apps/other"))
        .expect("noop mark");
    port.mark_target_scrub_completed("apps", &target_ref(), Some("apps/a"))
        .expect("mark");
    let plan_raw = state.lock().expect("lock").deployments[&("apps".into(), "demo-op".into())]["metadata"]["annotations"][FENCE_PLAN_ANNOTATION]
        .as_str()
        .expect("plan")
        .to_string();
    assert!(plan_raw.contains("\"scrubCompleted\":true"));

    // Second mark_target_scrub_completed call is a no-op without issuing PUT.
    let reqs_before_mark = state.lock().expect("lock").requests.len();
    port.mark_target_scrub_completed("apps", &target_ref(), Some("apps/a"))
        .expect("idempotent mark");
    assert!(
        !state.lock().expect("lock").requests[reqs_before_mark..]
            .iter()
            .any(|r| r.method == "PUT" || r.method == "PATCH"),
        "already-completed fence plan should not trigger a redundant PUT/PATCH"
    );

    port.unfence_and_restart_target(
        "apps",
        &target_ref(),
        DEFAULT_PAUSE_ANNOTATION,
        Some("apps/a"),
        "tok-unfence",
    )
    .expect("unfence");
    let st_unfence = port
        .target_workload_status("apps", &target_ref())
        .expect("st");
    assert_eq!(st_unfence.spec_replicas, 2);
    assert_eq!(
        st_unfence.restarted_generation.as_deref(),
        Some("tok-unfence")
    );
    assert!(!st_unfence.annotations.contains_key(FENCED_BY_ANNOTATION));

    // Bounce pods updates restarted-generation annotation.
    let rev_u = TargetExpectedRevision::from_status(&st_unfence);
    port.bounce_target_pods("apps", &target_ref(), &rev_u, "tok-bounce")
        .expect("bounce");
    assert_eq!(
        port.target_workload_status("apps", &target_ref())
            .expect("st")
            .restarted_generation
            .as_deref(),
        Some("tok-bounce")
    );

    // Pause-only circuit break (allow_scale_zero: false), unowned latch preservation, and clear.
    let rev_b = TargetExpectedRevision::from_status(
        &port
            .target_workload_status("apps", &target_ref())
            .expect("st"),
    );
    port.circuit_break_target(
        "apps",
        &target_ref(),
        &rev_b,
        DEFAULT_PAUSE_ANNOTATION,
        "apps/b",
        3,
        false,
    )
    .expect("pause cb");
    let st_cb = port
        .target_workload_status("apps", &target_ref())
        .expect("st");
    assert_eq!(st_cb.spec_replicas, 2);
    assert_eq!(
        st_cb
            .annotations
            .get(CIRCUIT_BROKEN_ANNOTATION)
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        st_cb
            .annotations
            .get(CIRCUIT_BROKEN_BY_ANNOTATION)
            .map(String::as_str),
        Some("apps/b")
    );
    // bounce_target_pods must reject while the pause-only circuit breaker is active (even with unchanged generation).
    let rev_cb = TargetExpectedRevision::from_status(&st_cb);
    assert!(matches!(
        port.bounce_target_pods("apps", &target_ref(), &rev_cb, "tok-blocked"),
        Err(PortError::Conflict(_))
    ));
    // Mismatched owner clear is a no-op.
    port.clear_circuit_breaker(
        "apps",
        &target_ref(),
        DEFAULT_PAUSE_ANNOTATION,
        "apps/other",
        "tok-noop",
    )
    .expect("noop clear");
    assert!(
        port.target_workload_status("apps", &target_ref())
            .expect("st")
            .annotations
            .contains_key(CIRCUIT_BROKEN_ANNOTATION)
    );
    port.clear_circuit_breaker(
        "apps",
        &target_ref(),
        DEFAULT_PAUSE_ANNOTATION,
        "apps/b",
        "tok-clear",
    )
    .expect("clear cb");
    let st_cleared = port
        .target_workload_status("apps", &target_ref())
        .expect("st");
    assert!(
        !st_cleared
            .annotations
            .contains_key(CIRCUIT_BROKEN_ANNOTATION)
    );
    assert_eq!(
        st_cleared.restarted_generation.as_deref(),
        Some("tok-clear")
    );

    // All 6 control mutations must use targeted PATCH, never full-struct PUT, preserving unknown fields.
    {
        let st = state.lock().expect("lock");
        assert!(
            !st.requests.iter().any(|r| r.method == "PUT"
                && r.path == "/apis/apps/v1/namespaces/apps/deployments/demo-op"),
            "control mutations must never issue full-struct Deployment PUT"
        );
        assert_eq!(
            st.deployments[&("apps".into(), "demo-op".into())]["spec"]["futureK8sField"],
            json!(true),
            "unknown future Kubernetes Deployment fields must survive Merge PATCH"
        );
    }

    // 409 conflict on patch surfaces as PortError::Conflict.
    state.lock().expect("lock").force_replace_conflict = true;
    let rev_c = TargetExpectedRevision::from_status(&st_cleared);
    assert!(matches!(
        port.bounce_target_pods("apps", &target_ref(), &rev_c, "tok-conflict"),
        Err(PortError::Conflict(_))
    ));
}

#[test]
fn impersonated_delete_and_strip_status_enforce_headers_idempotency_and_fallbacks() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["spec"]["replicas"] = json!(0);
        dep["metadata"]["annotations"] = json!({
            FENCED_BY_ANNOTATION: "apps/demo",
            FENCE_PLAN_ANNOTATION: r#"{"assayId":"assay-1","actions":[],"scrubCompleted":false,"targetUid":"uid-dep-1","targetGeneration":2}"#,
        });
        st.services.insert(
            ("apps".into(), "fin-svc".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "fin-svc",
                    "namespace": "apps",
                    "uid": "svc-uid-1",
                    "resourceVersion": "10",
                    "finalizers": ["service.kubernetes.io/load-balancer-cleanup"]
                }
            }),
        );
        st.namespaces.insert(
            "empty-ns-cluster".into(),
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "empty-ns-cluster", "uid": "ns-empty-uid", "resourceVersion": "1"}
            }),
        );
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "resourceVersion": "20"},
                "status": {"phase": "Ready"}
            }),
        );
        st.widgets.insert(
            ("apps".into(), "w2".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w2", "namespace": "apps", "uid": "w2-uid", "resourceVersion": "21"},
                "status": {
                    "parents": [
                        {"controllerName": "demo-op", "conditions": []},
                        {"controllerName": "other-op", "conditions": []}
                    ]
                }
            }),
        );
    }

    let guard = ScrubTargetGuard {
        expected: TargetExpectedRevision::new("uid-dep-1", 2),
        fenced_by: "apps/demo".into(),
        assay_id: Some("assay-1".into()),
    };

    let mut port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );

    // 1. Finalizing delete stamps deletionTimestamp + bumps RV; retry with original RV succeeds idempotently.
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "fin-svc");
    let svc_pre = ObjectPreconditions {
        uid: Some("svc-uid-1".into()),
        resource_version: Some("10".into()),
    };
    port.delete_object("apps", &target_ref(), &guard, &svc_key, &svc_pre)
        .expect("first delete");
    port.delete_object("apps", &target_ref(), &guard, &svc_key, &svc_pre)
        .expect("idempotent finalizing retry");

    // Follow-up GET 500 after DELETE 412 must surface as Transport (not Conflict).
    state.lock().expect("lock").injected_errors.insert(
        (
            "GET".into(),
            "/api/v1/namespaces/apps/services/fin-svc".into(),
        ),
        status_err(500, "InternalError", "transient read failure"),
    );
    assert!(matches!(
        port.delete_object("apps", &target_ref(), &guard, &svc_key, &svc_pre),
        Err(PortError::Transport(_))
    ));
    state.lock().expect("lock").injected_errors.clear();

    // Verify exact impersonation headers on DELETE and NO impersonation on post-412 follow-up GET.
    {
        let st = state.lock().expect("lock");
        let del_req = st
            .requests
            .iter()
            .find(|r| r.method == "DELETE" && r.path == "/api/v1/namespaces/apps/services/fin-svc")
            .expect("delete req");
        assert_eq!(
            del_req.impersonate_user.as_deref(),
            Some("system:serviceaccount:apps:demo-sa")
        );
        assert_eq!(
            del_req.impersonate_groups,
            vec![
                "system:serviceaccounts",
                "system:serviceaccounts:apps",
                "system:authenticated"
            ]
        );
        let get_req = st
            .requests
            .iter()
            .find(|r| r.method == "GET" && r.path == "/api/v1/namespaces/apps/services/fin-svc")
            .expect("post-412 get req");
        assert_eq!(
            get_req.impersonate_user, None,
            "post-412 delete verification GET must use cupeler's client without impersonation"
        );
        assert!(get_req.impersonate_groups.is_empty());
    }

    // Empty namespace string Some("") must resolve as cluster-scoped URL without `//`.
    let empty_ns_key = ObjectKey {
        gvr: GvrSelector::core("v1", "namespaces"),
        namespace: Some(String::new()),
        name: "empty-ns-cluster".into(),
    };
    port.delete_object(
        "apps",
        &target_ref(),
        &guard,
        &empty_ns_key,
        &ObjectPreconditions::default(),
    )
    .expect("cluster delete with empty namespace string");
    assert!(
        state
            .lock()
            .expect("lock")
            .requests
            .iter()
            .any(|r| r.method == "DELETE" && r.path == "/api/v1/namespaces/empty-ns-cluster")
    );

    // 2. strip_object_status: PUT /status 403 retries conditional PATCH /status on the *same* endpoint.
    let w_key = ObjectKey::namespaced(
        GvrSelector::new("example.org", "v1", "widgets"),
        "apps",
        "w1",
    );
    let w2_key = ObjectKey::namespaced(
        GvrSelector::new("example.org", "v1", "widgets"),
        "apps",
        "w2",
    );
    let rule = StatusStripRule::whole_status(GvrSelector::new("example.org", "v1", "widgets"));
    let slice_rule = StatusStripRule::shared_slice_by_field(
        GvrSelector::new("example.org", "v1", "widgets"),
        vec!["status".into(), "parents".into()],
        "controllerName",
        "demo-op",
    );
    let w_pre = ObjectPreconditions {
        uid: Some("w1-uid".into()),
        resource_version: Some("20".into()),
    };
    let w2_pre = ObjectPreconditions {
        uid: Some("w2-uid".into()),
        resource_version: Some("21".into()),
    };
    {
        let mut st = state.lock().expect("lock");
        st.injected_errors.insert(
            (
                "PUT".into(),
                "/apis/example.org/v1/namespaces/apps/widgets/w1/status".into(),
            ),
            status_err(403, "Forbidden", "update denied; patch only"),
        );
        st.injected_errors.insert(
            (
                "PUT".into(),
                "/apis/example.org/v1/namespaces/apps/widgets/w2/status".into(),
            ),
            status_err(403, "Forbidden", "update denied; patch only"),
        );
    }
    port.strip_object_status(
        "apps",
        &target_ref(),
        &guard,
        &w_key,
        std::slice::from_ref(&rule),
        &w_pre,
    )
    .expect("patch-only whole status strip");
    assert!(
        state.lock().expect("lock").widgets[&("apps".into(), "w1".into())]
            .get("status")
            .is_none()
    );
    port.strip_object_status(
        "apps",
        &target_ref(),
        &guard,
        &w2_key,
        std::slice::from_ref(&slice_rule),
        &w2_pre,
    )
    .expect("patch-only shared slice status strip");
    assert_eq!(
        state.lock().expect("lock").widgets[&("apps".into(), "w2".into())]["status"]["parents"],
        json!([{"controllerName": "other-op", "conditions": []}])
    );
    assert!(
        !state.lock().expect("lock").requests.iter().any(|r| {
            (r.method == "PUT" || r.method == "PATCH")
                && (r.path == "/apis/example.org/v1/namespaces/apps/widgets/w1"
                    || r.path == "/apis/example.org/v1/namespaces/apps/widgets/w2")
        }),
        "403 on /status must never fall back to main resource PUT/PATCH"
    );

    // 2b. Both PUT /status 403 AND PATCH /status 403 MUST return Forbidden without falling back to main.
    {
        let mut st = state.lock().expect("lock");
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "resourceVersion": "20"},
                "status": {"phase": "Ready"}
            }),
        );
        st.injected_errors.insert(
            (
                "PATCH".into(),
                "/apis/example.org/v1/namespaces/apps/widgets/w1/status".into(),
            ),
            status_err(403, "Forbidden", "no status patch either"),
        );
    }
    assert!(matches!(
        port.strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            std::slice::from_ref(&rule),
            &w_pre
        ),
        Err(PortError::Forbidden(_))
    ));
    assert!(
        !state.lock().expect("lock").requests.iter().any(|r| {
            (r.method == "PUT" || r.method == "PATCH")
                && r.path == "/apis/example.org/v1/namespaces/apps/widgets/w1"
        }),
        "403 on /status PUT+PATCH must never fall back to main resource PUT/PATCH"
    );

    // 2c. Statusful CRD: PUT /status 403 + PATCH /status 404 returns Conflict and invalidates
    // resource_meta when the object still exists, and Ok(()) only when the unimpersonated
    // follow-up GET confirms the object is gone.
    {
        let mut st = state.lock().expect("lock");
        st.injected_errors.clear();
        st.injected_errors.insert(
            (
                "PUT".into(),
                "/apis/example.org/v1/namespaces/apps/widgets/w1/status".into(),
            ),
            status_err(403, "Forbidden", "update denied; patch only"),
        );
        st.widget_status_subresource_404 = true;
    }
    let meta_key = ("example.org".into(), "v1".into(), "widgets".into());
    assert!(
        port.resource_meta
            .lock()
            .expect("lock")
            .contains_key(&meta_key),
        "expected widgets resource_meta to be cached before 404 drift"
    );
    assert!(matches!(
        port.strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            std::slice::from_ref(&rule),
            &w_pre,
        ),
        Err(PortError::Conflict(_))
    ));
    assert!(
        !port
            .resource_meta
            .lock()
            .expect("lock")
            .contains_key(&meta_key),
        "expected widgets resource_meta to be invalidated when write endpoint returns 404 on live object"
    );
    let disc_before = state
        .lock()
        .expect("lock")
        .requests
        .iter()
        .filter(|r| r.method == "GET" && r.path == "/apis/example.org/v1")
        .count();
    let _ = rt.block_on(port.gvr_has_status_subresource(&w_key.gvr));
    let disc_after = state
        .lock()
        .expect("lock")
        .requests
        .iter()
        .filter(|r| r.method == "GET" && r.path == "/apis/example.org/v1")
        .count();
    assert_eq!(
        disc_after,
        disc_before + 1,
        "subsequent discovery check must re-fetch /apis/example.org/v1 after invalidation"
    );
    // 2c-ii. Simulate object vanishing between initial GET and PATCH-after-403 and verify Ok(())
    // only when the unimpersonated follow-up GET confirms the object is absent.
    {
        let vanish_state = Arc::new(Mutex::new(MockClusterState::new()));
        {
            let mut st = vanish_state.lock().expect("lock");
            seed_demo_deployment(&mut st);
            let dep = st
                .deployments
                .get_mut(&("apps".into(), "demo-op".into()))
                .expect("dep");
            dep["spec"]["replicas"] = json!(0);
            dep["metadata"]["annotations"] = json!({
                FENCED_BY_ANNOTATION: "apps/demo",
                FENCE_PLAN_ANNOTATION: r#"{"assayId":"assay-1","actions":[],"scrubCompleted":false,"targetUid":"uid-dep-1","targetGeneration":2}"#,
            });
            st.widgets.insert(
                ("apps".into(), "w-gone".into()),
                json!({
                    "apiVersion": "example.org/v1",
                    "kind": "Widget",
                    "metadata": {"name": "w-gone", "namespace": "apps", "uid": "w-gone-uid", "resourceVersion": "30"},
                    "status": {"phase": "Ready"}
                }),
            );
            st.injected_errors.insert(
                (
                    "PUT".into(),
                    "/apis/example.org/v1/namespaces/apps/widgets/w-gone/status".into(),
                ),
                status_err(403, "Forbidden", "update denied; patch only"),
            );
        }
        let get_calls = Arc::new(AtomicU64::new(0));
        let vanish_svc = {
            let st_arc = Arc::clone(&vanish_state);
            let get_calls = Arc::clone(&get_calls);
            service_fn(move |req: Request<Body>| {
                let st_arc = Arc::clone(&st_arc);
                let get_calls = Arc::clone(&get_calls);
                async move {
                    let method = req.method().to_string();
                    let path = req.uri().path().to_string();
                    let query = req.uri().query().map(str::to_string);
                    let body_bytes = req.into_body().collect().await.expect("collect").to_bytes();
                    let mut st = st_arc.lock().expect("lock");
                    if method == "PATCH"
                        && path == "/apis/example.org/v1/namespaces/apps/widgets/w-gone/status"
                    {
                        st.widgets.remove(&("apps".into(), "w-gone".into()));
                        let (code, body) = status_err(404, "NotFound", "vanished before patch");
                        return Ok::<_, std::convert::Infallible>(json_response(code, &body));
                    }
                    if method == "GET"
                        && path == "/apis/example.org/v1/namespaces/apps/widgets/w-gone"
                    {
                        get_calls.fetch_add(1, Ordering::SeqCst);
                    }
                    if let Some(err) = st.injected_errors.get(&(method.clone(), path.clone())) {
                        let (code, body) = err.clone();
                        return Ok::<_, std::convert::Infallible>(json_response(code, &body));
                    }
                    let (code, val) =
                        route_cluster(&mut st, &method, &path, query.as_deref(), &body_bytes);
                    Ok::<_, std::convert::Infallible>(json_response(code, &val))
                }
            })
        };
        let vanish_client = {
            let _guard = rt.handle().enter();
            kube::Client::new(vanish_svc, "apps")
        };
        let mut vanish_port = KubeClusterPort::new(
            vanish_client,
            rt.handle().clone(),
            KubeClusterPortConfig::default(),
        );
        let gone_key = ObjectKey::namespaced(
            GvrSelector::new("example.org", "v1", "widgets"),
            "apps",
            "w-gone",
        );
        vanish_port
            .strip_object_status(
                "apps",
                &target_ref(),
                &guard,
                &gone_key,
                std::slice::from_ref(&rule),
                &ObjectPreconditions {
                    uid: Some("w-gone-uid".into()),
                    resource_version: Some("30".into()),
                },
            )
            .expect("PUT 403 + PATCH 404 with deleted object succeeds");
        assert_eq!(
            get_calls.load(Ordering::SeqCst),
            2,
            "expected initial impersonated GET plus unimpersonated 404 verification GET"
        );
    }

    // 3. Statusless CRD (no `widgets/status` in discovery): strip_object_status targets the main
    // resource directly (even when `/widgets/w1/status` returns 403) for both PUT and PUT 403 -> PATCH.
    {
        let mut st = state.lock().expect("lock");
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "resourceVersion": "20"},
                "status": {"phase": "Ready"}
            }),
        );
        st.group_resources.insert(
            "/apis/example.org/v1".into(),
            (
                StatusCode::OK,
                json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "example.org/v1",
                    "resources": [
                        {"name": "widgets", "namespaced": true, "kind": "Widget", "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}
                    ]
                }),
            ),
        );
        st.widget_status_subresource_404 = false;
        st.injected_errors.clear();
        st.injected_errors.insert(
            (
                "PUT".into(),
                "/apis/example.org/v1/namespaces/apps/widgets/w1/status".into(),
            ),
            status_err(403, "Forbidden", "must never touch /status"),
        );
        st.injected_errors.insert(
            (
                "PATCH".into(),
                "/apis/example.org/v1/namespaces/apps/widgets/w1/status".into(),
            ),
            status_err(403, "Forbidden", "must never touch /status"),
        );
    }
    let mut statusless_port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let reqs_before_put = state.lock().expect("lock").requests.len();
    statusless_port
        .strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            std::slice::from_ref(&rule),
            &w_pre,
        )
        .expect("statusless main PUT");
    assert!(
        state.lock().expect("lock").widgets[&("apps".into(), "w1".into())]
            .get("status")
            .is_none()
    );
    assert!(
        !state.lock().expect("lock").requests[reqs_before_put..]
            .iter()
            .any(|r| r.path.ends_with("/widgets/w1/status")),
        "statusless CRD must never call /widgets/w1/status"
    );

    // Also verify statusless CRD PUT 403 -> PATCH on the main resource.
    {
        let mut st = state.lock().expect("lock");
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "resourceVersion": "20"},
                "status": {"phase": "Ready"}
            }),
        );
        st.injected_errors.insert(
            (
                "PUT".into(),
                "/apis/example.org/v1/namespaces/apps/widgets/w1".into(),
            ),
            status_err(403, "Forbidden", "update denied; patch only"),
        );
    }
    let reqs_before_patch = state.lock().expect("lock").requests.len();
    statusless_port
        .strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            std::slice::from_ref(&rule),
            &w_pre,
        )
        .expect("statusless main PUT 403 -> PATCH");
    assert!(
        state.lock().expect("lock").widgets[&("apps".into(), "w1".into())]
            .get("status")
            .is_none()
    );
    assert!(
        state.lock().expect("lock").requests[reqs_before_patch..]
            .iter()
            .any(|r| r.method == "PATCH"
                && r.path == "/apis/example.org/v1/namespaces/apps/widgets/w1")
    );
    assert!(
        !state.lock().expect("lock").requests[reqs_before_patch..]
            .iter()
            .any(|r| r.path.ends_with("/widgets/w1/status")),
        "statusless CRD PATCH retry must never call /widgets/w1/status"
    );
    state.lock().expect("lock").injected_errors.clear();

    // 4. UID mismatch returns Conflict; no-op strip returns Ok without issuing PUT/PATCH.
    let reqs_before = state.lock().expect("lock").requests.len();
    port.strip_object_status(
        "apps",
        &target_ref(),
        &guard,
        &w_key,
        std::slice::from_ref(&rule),
        &ObjectPreconditions {
            uid: Some("w1-uid".into()),
            resource_version: None,
        },
    )
    .expect("noop strip");
    assert!(
        !state.lock().expect("lock").requests[reqs_before..]
            .iter()
            .any(|r| r.method == "PUT" || r.method == "PATCH")
    );
    assert!(matches!(
        port.strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            std::slice::from_ref(&rule),
            &ObjectPreconditions {
                uid: Some("wrong-uid".into()),
                resource_version: None,
            },
        ),
        Err(PortError::Conflict(_))
    ));

    // 5. ScrubTargetGuard rejects UID swap and unfenced replicas > 0 with ZERO child writes.
    {
        let mut st = state.lock().expect("lock");
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["metadata"]["uid"] = json!("uid-dep-replaced");
    }
    let reqs_before_swap = state.lock().expect("lock").requests.len();
    assert!(matches!(
        port.delete_object("apps", &target_ref(), &guard, &svc_key, &svc_pre),
        Err(PortError::Conflict(_))
    ));
    assert!(matches!(
        port.strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            std::slice::from_ref(&rule),
            &ObjectPreconditions::default(),
        ),
        Err(PortError::Conflict(_))
    ));
    assert!(
        !state.lock().expect("lock").requests[reqs_before_swap..]
            .iter()
            .any(|r| matches!(r.method.as_str(), "DELETE" | "PUT" | "PATCH")),
        "UID-swapped target must reject scrub with zero child mutations"
    );

    {
        let mut st = state.lock().expect("lock");
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["metadata"]["uid"] = json!("uid-dep-1");
        dep["spec"]["replicas"] = json!(1);
    }
    let reqs_before_unfence = state.lock().expect("lock").requests.len();
    assert!(matches!(
        port.delete_object("apps", &target_ref(), &guard, &svc_key, &svc_pre),
        Err(PortError::Conflict(_))
    ));
    assert!(matches!(
        port.strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            &[rule],
            &ObjectPreconditions::default(),
        ),
        Err(PortError::Conflict(_))
    ));
    assert!(
        !state.lock().expect("lock").requests[reqs_before_unfence..]
            .iter()
            .any(|r| matches!(r.method.as_str(), "DELETE" | "PUT" | "PATCH")),
        "unscaled target must reject scrub with zero child mutations"
    );
}

#[test]
fn run_sync_bridges_multithread_separate_current_thread_and_guards_same_runtime() {
    let rt_mt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt_mt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt_mt.handle()),
        rt_mt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    rt_mt.block_on(async {
        assert!(port.get_cupel("apps", "none").expect("mt").is_none());
    });
    let rt_ct = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt_ct");
    rt_ct.block_on(async {
        assert!(port.get_cupel("apps", "none").expect("ct").is_none());
    });

    let same_port = KubeClusterPort::new(
        make_client(state, rt_ct.handle()),
        rt_ct.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt_ct.block_on(async {
            let _ = same_port.get_cupel("apps", "none");
        });
    }));
    assert!(panic_res.is_err());
}

#[test]
fn end_to_end_reconcile_cupel_with_live_kube_port_and_live_sandbox_backend() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let host_state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = host_state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        seed_demo_rbac(&mut st);
        // Drop wildcard rule so discovery reports clean RBAC.
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "generation": 1, "resourceVersion": "5"},
                "spec": {"size": 1}
            }),
        );
        st.services.insert(
            ("apps".into(), "web".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "web",
                    "namespace": "apps",
                    "uid": "svc-web-uid",
                    "generation": 1,
                    "resourceVersion": "7",
                    "ownerReferences": [{
                        "apiVersion": "example.org/v1",
                        "kind": "Widget",
                        "name": "w1",
                        "uid": "w1-uid",
                        "controller": true
                    }],
                    "managedFields": [{"manager": "demo-op", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"ports": [{"port": 80}]},
                "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]}}
            }),
        );
        let spec: CupelSpec = serde_json::from_value(json!({
            "targetRef": target_ref(),
            "mode": AssayMode::Audit,
            "prodQuietPeriodSeconds": 15,
            "oracleQuietPeriodSeconds": 15,
            "maxSettleTimeoutSeconds": 180,
            "discovery": {
                "fieldManagers": ["demo-op"]
            },
            "replayExternalStatus": {
                "enabled": true,
                "rules": [{
                    "gvr": {"group": "", "version": "v1", "resource": "services"},
                    "statusPaths": [["loadBalancer"]]
                }]
            }
        }))
        .expect("spec");
        let mut cupel = Cupel::new("demo", spec);
        cupel.metadata = ObjectMeta {
            name: Some("demo".into()),
            namespace: Some("apps".into()),
            uid: Some("cupel-uid-1".into()),
            generation: Some(1),
            resource_version: Some("1".into()),
            ..Default::default()
        };
        st.cupels.insert(
            ("apps".into(), "demo".into()),
            serde_json::to_value(&cupel).expect("json"),
        );
    }

    let scratch_patches = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let scratch_factory: ScratchClientFactory = {
        let scratch_patches = Arc::clone(&scratch_patches);
        Arc::new(move |_ns, _cfg| {
            let scratch_patches = Arc::clone(&scratch_patches);
            let svc = service_fn(move |req: Request<Body>| {
                let scratch_patches = Arc::clone(&scratch_patches);
                async move {
                    let method = req.method().to_string();
                    let path = req.uri().path().to_string();
                    let body = req.into_body().collect().await.expect("collect").to_bytes();
                    if path == "/readyz" {
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Body::from(Bytes::from_static(b"ok")))
                                .expect("ok"),
                        );
                    }
                    if method == "PATCH" && path.ends_with("/status") {
                        let patch: Value = serde_json::from_slice(&body).expect("patch");
                        scratch_patches.lock().expect("lock").push((path, patch));
                        return Ok::<_, std::convert::Infallible>(json_response(
                            StatusCode::OK,
                            &json!({}),
                        ));
                    }
                    if method == "GET" && path == "/apis/example.org/v1/widgets" {
                        return Ok::<_, std::convert::Infallible>(json_response(
                            StatusCode::OK,
                            &json!({
                                "apiVersion": "example.org/v1",
                                "kind": "WidgetList",
                                "items": [{
                                    "apiVersion": "example.org/v1",
                                    "kind": "Widget",
                                    "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "generation": 1, "resourceVersion": "5"},
                                    "spec": {"size": 1}
                                }]
                            }),
                        ));
                    }
                    if method == "GET" && path == "/api/v1/services" {
                        let has_replay = !scratch_patches.lock().expect("lock").is_empty();
                        let mut item = json!({
                            "apiVersion": "v1",
                            "kind": "Service",
                            "metadata": {
                                "name": "web",
                                "namespace": "apps",
                                "uid": "svc-shadow-uid",
                                "generation": 1,
                                "resourceVersion": if has_replay { "8" } else { "7" },
                                "ownerReferences": [{
                                    "apiVersion": "example.org/v1",
                                    "kind": "Widget",
                                    "name": "w1",
                                    "uid": "w1-uid",
                                    "controller": true
                                }],
                                "managedFields": [{"manager": "demo-op", "fieldsV1": {"f:spec": {}}}]
                            },
                            "spec": {"ports": [{"port": 80}]}
                        });
                        if has_replay {
                            item["status"] =
                                json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]}});
                        }
                        return Ok::<_, std::convert::Infallible>(json_response(
                            StatusCode::OK,
                            &json!({"apiVersion": "v1", "kind": "ServiceList", "items": [item]}),
                        ));
                    }
                    Ok::<_, std::convert::Infallible>(json_response(
                        StatusCode::OK,
                        &json!({"apiVersion": "v1", "kind": "List", "items": []}),
                    ))
                }
            });
            Ok(kube::Client::new(svc, "default"))
        })
    };

    let mut cluster = KubeClusterPort::with_clock(
        make_client(Arc::clone(&host_state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
        Arc::clone(&clock),
    );
    let mut sandboxes = KubeSandboxBackend::with_hooks(
        make_client(Arc::clone(&host_state), rt.handle()),
        rt.handle().clone(),
        KubeSandboxConfig {
            controller_namespace: "cupeler-system".into(),
            egress_canary: None,
        },
        scratch_factory,
        Arc::clone(&clock),
    );

    // 1. Add finalizer.
    assert_eq!(
        reconcile_cupel("apps", "demo", &mut cluster, &mut sandboxes).expect("r1"),
        ReconcileOutcome::RequeueImmediate
    );
    // 2. First prod quiescence frame.
    assert!(matches!(
        reconcile_cupel("apps", "demo", &mut cluster, &mut sandboxes).expect("r2"),
        ReconcileOutcome::RequeueAfterSecs(_)
    ));
    // 3. After prodQuietPeriodSeconds (15s), provisions live sandbox with cloned Deployment + CRD.
    now.store(1_020, Ordering::SeqCst);
    assert!(matches!(
        reconcile_cupel("apps", "demo", &mut cluster, &mut sandboxes).expect("r3"),
        ReconcileOutcome::RequeueAfterSecs(_)
    ));
    let sandbox_ns = cluster
        .get_cupel("apps", "demo")
        .expect("get")
        .expect("cupel")
        .status
        .expect("st")
        .active_assay
        .expect("active assay")
        .sandbox_namespace;
    {
        let mut st = host_state.lock().expect("lock");
        assert!(
            st.secrets
                .contains_key(&(sandbox_ns.clone(), "cupeler-kine-seed-0000".into()))
        );
        st.pods
            .get_mut(&(sandbox_ns.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
    }
    // 4. Spawn shadow Pod, verify CRD fetch and cloned Pod spec, mark started, replay Service.status, settle shadow.
    let _ = reconcile_cupel("apps", "demo", &mut cluster, &mut sandboxes).expect("r4 spawn");
    {
        let mut st = host_state.lock().expect("lock");
        assert!(
            st.requests.iter().any(|r| {
                r.method == "GET"
                    && r.path
                        == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.org"
            }),
            "provision_sandbox should fetch CRD manifests for custom GVRs"
        );
        let shadow_pod = st
            .pods
            .get_mut(&(sandbox_ns.clone(), "shadow-demo-op".into()))
            .expect("shadow");
        let container = shadow_pod["spec"]["containers"]
            .as_array()
            .expect("containers")
            .iter()
            .find(|c| c["name"].as_str() == Some("manager"))
            .expect("manager container");
        assert_eq!(
            container["image"].as_str(),
            Some("ghcr.io/example/demo-op:v1")
        );
        let args = container
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        assert!(
            !args.iter().any(|arg| arg == "--leader-elect=true"),
            "shadow Pod should strip --leader-elect=true, got args={args:?}"
        );
        shadow_pod["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-1", "restartCount": 0, "state": {"running": {}}}]
        });
    }
    now.store(1_025, Ordering::SeqCst);
    let _ = reconcile_cupel("apps", "demo", &mut cluster, &mut sandboxes).expect("r5 replay");
    assert_eq!(scratch_patches.lock().expect("lock").len(), 1);
    now.store(1_030, Ordering::SeqCst);
    let _ = reconcile_cupel("apps", "demo", &mut cluster, &mut sandboxes).expect("r6 baseline");
    now.store(1_050, Ordering::SeqCst);
    let _ = reconcile_cupel("apps", "demo", &mut cluster, &mut sandboxes).expect("r7 converge");

    let final_cupel = cluster
        .get_cupel("apps", "demo")
        .expect("get")
        .expect("cupel");
    assert_eq!(
        final_cupel.status.as_ref().expect("st").phase,
        CupelPhase::Converged
    );
    assert!(
        !host_state
            .lock()
            .expect("lock")
            .namespaces
            .contains_key(&sandbox_ns)
    );
}

#[test]
fn sandbox_namespace_filter_excludes_managed_and_preserves_user_namespaces() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        st.namespaces.insert(
            "apps".into(),
            json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "apps", "uid": "ns-apps"}}),
        );
        // Terminating cupeler-managed sandbox namespace MUST still be excluded.
        st.namespaces.insert(
            "cupeler-assay-term".into(),
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": "cupeler-assay-term",
                    "uid": "ns-term",
                    "deletionTimestamp": "2026-12-19T12:00:00Z",
                    "labels": {
                        "cupeler.org/managed-by": "cupeler",
                        "cupeler.org/assay-id": "term"
                    }
                }
            }),
        );
        st.services.insert(
            ("cupeler-assay-term".into(), "scratch-apiserver".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "scratch-apiserver", "namespace": "cupeler-assay-term", "uid": "svc-sb", "resourceVersion": "1"}
            }),
        );
        // Unrelated user namespace sharing the prefix WITHOUT cupeler labels MUST be kept.
        st.namespaces.insert(
            "cupeler-assay-user".into(),
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "cupeler-assay-user", "uid": "ns-user"}
            }),
        );
        st.services.insert(
            ("cupeler-assay-user".into(), "app".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "app", "namespace": "cupeler-assay-user", "uid": "svc-user", "resourceVersion": "2"}
            }),
        );
        st.services.insert(
            ("apps".into(), "live".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "live", "namespace": "apps", "uid": "svc-live", "resourceVersion": "3"}
            }),
        );
    }

    let port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );

    let svc_gvr = GvrSelector::core("v1", "services");
    let ns_gvr = GvrSelector::core("v1", "namespaces");
    let mut fp = DiscoveredFootprint::default();
    fp.input_gvrs.insert(svc_gvr.clone());
    fp.input_scopes
        .insert(svc_gvr.clone(), ResourceScope::Cluster);
    fp.input_gvrs.insert(ns_gvr.clone());
    fp.input_scopes
        .insert(ns_gvr.clone(), ResourceScope::Cluster);

    let sb_ns_key = ObjectKey::cluster(ns_gvr.clone(), "cupeler-assay-term");
    let user_ns_key = ObjectKey::cluster(ns_gvr, "cupeler-assay-user");
    let sb_svc_key =
        ObjectKey::namespaced(svc_gvr.clone(), "cupeler-assay-term", "scratch-apiserver");
    let user_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "cupeler-assay-user", "app");
    let live_svc_key = ObjectKey::namespaced(svc_gvr, "apps", "live");

    let snap = port.snapshot_cluster(&fp, "apps").expect("snapshot");
    assert!(!snap.objects.contains_key(&sb_ns_key));
    assert!(!snap.objects.contains_key(&sb_svc_key));
    assert!(snap.objects.contains_key(&user_ns_key));
    assert!(snap.objects.contains_key(&user_svc_key));
    assert!(snap.objects.contains_key(&live_svc_key));

    let frames = port
        .observation_frames("apps", &target_ref(), &fp, None)
        .expect("frames");
    assert_eq!(frames.len(), 1);
    assert!(!frames[0].versions.contains_key(&sb_ns_key));
    assert!(!frames[0].versions.contains_key(&sb_svc_key));
    assert!(frames[0].versions.contains_key(&user_ns_key));
    assert!(frames[0].versions.contains_key(&user_svc_key));
    assert!(frames[0].versions.contains_key(&live_svc_key));
}

#[test]
fn count_live_owned_pods_handles_match_expressions_and_standalone_foreign_rs() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        st.deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep")["spec"]["selector"] = json!({
            "matchLabels": {"app": "demo-op"},
            "matchExpressions": [
                {"key": "tier", "operator": "In", "values": ["ctrl", "ops"]},
                {"key": "env", "operator": "NotIn", "values": ["canary"]},
                {"key": "track", "operator": "Exists"},
                {"key": "deprecated", "operator": "DoesNotExist"}
            ]
        });
        // Standalone ReplicaSet with NO ownerReferences MUST be excluded from GC'd fallback.
        st.replicasets.insert(
            ("apps".into(), "standalone-rs".into()),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {"name": "standalone-rs", "namespace": "apps", "uid": "rs-standalone"}
            }),
        );
        // Foreign Argo-Rollouts-style ReplicaSet omitting `app: demo-op` MUST still be discovered
        // via unfiltered ReplicaSet LIST so its Pod with matching labels is excluded.
        st.replicasets.insert(
            ("apps".into(), "rollouts-rs".into()),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "rollouts-rs",
                    "namespace": "apps",
                    "uid": "rs-rollouts",
                    "labels": {"rollouts-pod-template-hash": "abc"}
                }
            }),
        );
        // Matching GC'd-RS Pod -> MUST be counted.
        st.pods.insert(
            ("apps".into(), "p-match".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "p-match",
                    "namespace": "apps",
                    "labels": {"app": "demo-op", "tier": "ctrl", "env": "prod", "track": "stable"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "gone-rs", "uid": "rs-gone"}]
                },
                "status": {"phase": "Running"}
            }),
        );
        // Pod owned by standalone foreign ReplicaSet -> MUST be ignored even with matching labels.
        st.pods.insert(
            ("apps".into(), "p-standalone".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "p-standalone",
                    "namespace": "apps",
                    "labels": {"app": "demo-op", "tier": "ctrl", "env": "prod", "track": "stable"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "standalone-rs", "uid": "rs-standalone"}]
                },
                "status": {"phase": "Running"}
            }),
        );
        // Pod owned by Argo-Rollouts-style foreign ReplicaSet -> MUST be ignored even with matching labels.
        st.pods.insert(
            ("apps".into(), "p-rollouts".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "p-rollouts",
                    "namespace": "apps",
                    "labels": {"app": "demo-op", "tier": "ctrl", "env": "prod", "track": "stable"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "rollouts-rs", "uid": "rs-rollouts"}]
                },
                "status": {"phase": "Running"}
            }),
        );
        // Pods violating each matchExpression operator -> MUST be ignored.
        for (name, labels) in [
            (
                "p-bad-in",
                json!({"app": "demo-op", "tier": "web", "env": "prod", "track": "stable"}),
            ),
            (
                "p-bad-notin",
                json!({"app": "demo-op", "tier": "ops", "env": "canary", "track": "stable"}),
            ),
            (
                "p-bad-exists",
                json!({"app": "demo-op", "tier": "ops", "env": "prod"}),
            ),
            (
                "p-bad-dne",
                json!({"app": "demo-op", "tier": "ops", "env": "prod", "track": "stable", "deprecated": "1"}),
            ),
        ] {
            st.pods.insert(
                ("apps".into(), name.into()),
                json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": name,
                        "namespace": "apps",
                        "labels": labels,
                        "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "gone-rs", "uid": "rs-gone"}]
                    },
                    "status": {"phase": "Running"}
                }),
            );
        }
    }

    let port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let st0 = port
        .target_workload_status("apps", &target_ref())
        .expect("status");
    assert_eq!(st0.live_owned_pods, Some(1));

    let st = state.lock().expect("lock");
    let rs_req = st
        .requests
        .iter()
        .find(|r| r.method == "GET" && r.path == "/apis/apps/v1/namespaces/apps/replicasets")
        .expect("rs list req");
    assert!(
        !rs_req
            .query
            .as_deref()
            .is_some_and(|q| q.contains("labelSelector=")),
        "ReplicaSet LIST must be unfiltered to capture foreign ReplicaSets: {:?}",
        rs_req.query
    );
    let pod_req = st
        .requests
        .iter()
        .find(|r| r.method == "GET" && r.path == "/api/v1/namespaces/apps/pods")
        .expect("pod list req");
    let q = pod_req.query.as_deref().expect("labelSelector query");
    assert!(q.contains("labelSelector="), "expected labelSelector: {q}");
    assert!(q.contains("tier") && q.contains("notin") && q.contains("deprecated"));
}

#[test]
fn observation_frames_isolate_interleaved_footprints_for_same_target() {
    use cupeler_core::quiescence::{
        QuiescenceAttribution, QuiescenceVerdict, evaluate_quiescence_with_attribution,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        st.configmaps.insert(
            ("apps".into(), "cm1".into()),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cm1", "namespace": "apps", "uid": "cm-1", "resourceVersion": "1"}
            }),
        );
        st.services.insert(
            ("apps".into(), "svc1".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "svc1", "namespace": "apps", "uid": "svc-1", "resourceVersion": "1"}
            }),
        );
    }
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let port = KubeClusterPort::with_clock(
        make_client(state, rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig {
            max_observation_scopes: 4,
            ..Default::default()
        },
        clock,
    );

    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let mut fp_cm = DiscoveredFootprint::default();
    fp_cm.input_gvrs.insert(cm_gvr.clone());
    fp_cm
        .input_scopes
        .insert(cm_gvr.clone(), ResourceScope::from_namespace(Some("apps")));

    let svc_gvr = GvrSelector::core("v1", "services");
    let mut fp_svc = DiscoveredFootprint::default();
    fp_svc.input_gvrs.insert(svc_gvr.clone());
    fp_svc
        .input_scopes
        .insert(svc_gvr, ResourceScope::from_namespace(Some("apps")));

    let mut last_cm = Vec::new();
    let mut last_svc = Vec::new();
    // Interleave 20 distinct one-off scopes (2 per tick) while keeping fp_cm and fp_svc active.
    for tick in 0..10u64 {
        now.store(1_000 + tick * 5, Ordering::SeqCst);
        last_cm = port
            .observation_frames("apps", &target_ref(), &fp_cm, None)
            .expect("cm frames");
        last_svc = port
            .observation_frames("apps", &target_ref(), &fp_svc, None)
            .expect("svc frames");
        for offset in 0..2u64 {
            let ns = format!("one-off-{}", tick * 2 + offset);
            let mut fp_tmp = DiscoveredFootprint::default();
            fp_tmp.input_gvrs.insert(cm_gvr.clone());
            fp_tmp
                .input_scopes
                .insert(cm_gvr.clone(), ResourceScope::from_namespace(Some(&ns)));
            port.observation_frames("apps", &target_ref(), &fp_tmp, None)
                .expect("one-off frames");
            assert!(
                port.observation_history.lock().expect("lock").len() <= 4,
                "LRU observation scope cache must stay bounded at max_observation_scopes=4"
            );
        }
    }
    let attr = QuiescenceAttribution::default();
    assert!(matches!(
        evaluate_quiescence_with_attribution(&last_cm, 30, 3, &attr, None),
        QuiescenceVerdict::Quiescent { .. }
    ));
    assert!(matches!(
        evaluate_quiescence_with_attribution(&last_svc, 30, 3, &attr, None),
        QuiescenceVerdict::Quiescent { .. }
    ));
}

#[test]
fn observation_frames_rejects_mid_scan_404_without_polluting_history() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        st.paginate_widgets = true;
        st.fail_widget_list_page_2 = true;
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "resourceVersion": "1"}
            }),
        );
        st.widgets.insert(
            ("apps".into(), "w2".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w2", "namespace": "apps", "uid": "w2-uid", "resourceVersion": "2"}
            }),
        );
    }
    let port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let widget_gvr = GvrSelector::new("example.org", "v1", "widgets");
    let mut fp = DiscoveredFootprint::default();
    fp.input_gvrs.insert(widget_gvr.clone());
    fp.input_scopes
        .insert(widget_gvr, ResourceScope::from_namespace(Some("apps")));

    let err = port
        .observation_frames("apps", &target_ref(), &fp, None)
        .expect_err("mid-scan 404 must fail");
    assert!(
        matches!(err, PortError::Transport(_)),
        "expected Transport error on mid-scan 404, got {err:?}"
    );
    assert_eq!(
        port.observation_history.lock().expect("lock").len(),
        0,
        "partial paginated scan must not be committed to observation_history"
    );
    assert!(
        state.lock().expect("lock").requests.iter().any(|r| {
            r.method == "GET"
                && r.path == "/apis/example.org/v1/namespaces/apps/widgets"
                && r.query
                    .as_deref()
                    .is_some_and(|q| q.contains("continue=page-2"))
        }),
        "expected page-2 continue request"
    );
}

#[test]
fn crd_webhook_conversion_normalizes_single_version_and_fails_closed_multi_version() {
    use cupeler_sandbox::backend::SandboxError;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        st.crds.insert(
            "widgets.example.org".into(),
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "widgets.example.org"},
                "spec": {
                    "group": "example.org",
                    "names": {"plural": "widgets", "kind": "Widget"},
                    "scope": "Namespaced",
                    "conversion": {
                        "strategy": "Webhook",
                        "webhook": {
                            "conversionReviewVersions": ["v1"],
                            "clientConfig": {"url": "https://webhook.example.org/convert"}
                        }
                    },
                    "versions": [
                        {"name": "v1", "served": true, "storage": true},
                        {"name": "v1beta1", "served": true, "storage": false}
                    ]
                },
                "status": {"storedVersions": ["v1beta1", "v1"]}
            }),
        );
    }
    let port = KubeClusterPort::new(
        make_client(state, rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );

    // Upgraded CRD with historical status.storedVersions ["v1beta1", "v1"] requested at storage
    // version v1 succeeds, sets v1beta1.served = false, keeps v1.served = true, and resets
    // status.storedVersions to ["v1"].
    let single = port
        .crd_manifests_for_gvrs(&BTreeSet::from([GvrSelector::new(
            "example.org",
            "v1",
            "widgets",
        )]))
        .expect("single-version webhook normalized");
    assert_eq!(single.len(), 1);
    assert_eq!(
        single[0].pointer("/spec/conversion"),
        Some(&json!({"strategy": "None"}))
    );
    let versions = single[0]
        .pointer("/spec/versions")
        .and_then(Value::as_array)
        .expect("versions");
    assert_eq!(
        versions
            .iter()
            .find(|v| v.get("name").and_then(Value::as_str) == Some("v1"))
            .and_then(|v| v.get("served"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        versions
            .iter()
            .find(|v| v.get("name").and_then(Value::as_str) == Some("v1beta1"))
            .and_then(|v| v.get("served"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        single[0].pointer("/status/storedVersions"),
        Some(&json!(["v1"]))
    );

    // Multi-version or non-storage version request fails closed with InvalidManifest.
    let multi_err = port
        .crd_manifests_for_gvrs(&BTreeSet::from([
            GvrSelector::new("example.org", "v1", "widgets"),
            GvrSelector::new("example.org", "v1beta1", "widgets"),
        ]))
        .expect_err("multi-version webhook must fail closed");
    assert!(matches!(
        multi_err,
        PortError::Sandbox(SandboxError::InvalidManifest(_))
    ));

    let non_storage_err = port
        .crd_manifests_for_gvrs(&BTreeSet::from([GvrSelector::new(
            "example.org",
            "v1beta1",
            "widgets",
        )]))
        .expect_err("non-storage webhook version must fail closed");
    assert!(matches!(
        non_storage_err,
        PortError::Sandbox(SandboxError::InvalidManifest(_))
    ));
}

#[test]
fn max_observation_frames_clamps_to_oscillation_detection_floor() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let port = KubeClusterPort::with_clock(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig {
            max_observation_frames: 2,
            ..Default::default()
        },
        clock,
    );

    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let mut fp = DiscoveredFootprint::default();
    fp.input_gvrs.insert(cm_gvr.clone());
    fp.input_scopes
        .insert(cm_gvr, ResourceScope::from_namespace(Some("apps")));

    let mut frames = Vec::new();
    for rv in 1..=6u64 {
        now.store(1_000 + rv * 5, Ordering::SeqCst);
        state.lock().expect("lock").configmaps.insert(
            ("apps".into(), "cm1".into()),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cm1", "namespace": "apps", "uid": "cm-1", "resourceVersion": rv.to_string()}
            }),
        );
        frames = port
            .observation_frames("apps", &target_ref(), &fp, None)
            .expect("frames");
    }
    assert_eq!(MIN_OBSERVATION_FRAMES, 5);
    assert_eq!(frames.len(), MIN_OBSERVATION_FRAMES);
}

#[test]
fn inspect_target_excludes_rolebindings_in_sandbox_namespaces() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        seed_demo_rbac(&mut st);
        st.namespaces.insert(
            "cupeler-assay-live".into(),
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": "cupeler-assay-live",
                    "uid": "ns-sb-live",
                    "labels": {
                        "cupeler.org/managed-by": "cupeler",
                        "cupeler.org/assay-id": "live"
                    }
                }
            }),
        );
        st.roles.insert(
            ("cupeler-assay-live".into(), "sb-secret-reader".into()),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "sb-secret-reader", "namespace": "cupeler-assay-live"},
                "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch"]}]
            }),
        );
        st.role_bindings.insert(
            ("cupeler-assay-live".into(), "sb-rb".into()),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "sb-rb", "namespace": "cupeler-assay-live"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "sb-secret-reader"},
                "subjects": [{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": "system:authenticated"}]
            }),
        );
        st.roles.insert(
            ("apps".into(), "normal-reader".into()),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "normal-reader", "namespace": "apps"},
                "rules": [{"apiGroups": [""], "resources": ["endpoints"], "verbs": ["get", "list"]}]
            }),
        );
        st.role_bindings.insert(
            ("apps".into(), "normal-rb".into()),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "normal-rb", "namespace": "apps"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "normal-reader"},
                "subjects": [{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": "system:authenticated"}]
            }),
        );
    }

    let port = KubeClusterPort::new(
        make_client(state, rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let info = port.inspect_target("apps", &target_ref()).expect("inspect");
    assert!(
        !info
            .rbac_rules
            .iter()
            .any(|r| r.namespace.as_deref() == Some("cupeler-assay-live")),
        "RoleBindings inside active sandbox namespaces must be excluded from RBAC discovery"
    );
    assert!(
        info.rbac_rules
            .iter()
            .any(|r| r.namespace.as_deref() == Some("apps")
                && r.resources.contains(&"endpoints".to_string())),
        "RoleBindings in normal namespaces must still be collected"
    );
}

#[test]
fn drive_active_fence_restores_target_when_status_endpoint_disappears() {
    use cupeler_sandbox::backend::InMemorySandboxBackend;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let widget_gvr = GvrSelector::new("example.org", "v1", "widgets");
    let widget_key = ObjectKey::namespaced(widget_gvr.clone(), "apps", "w1");
    let plan = crate::port::PersistedFencePlan {
        assay_id: Some("assay-drift-1".into()),
        scrub_completed: false,
        actions: vec![crate::port::PersistedScrubAction::StripStatus {
            key: widget_key.clone(),
            rules: vec![StatusStripRule::whole_status(widget_gvr.clone())],
            preconditions: ObjectPreconditions {
                uid: Some("w1-uid".into()),
                resource_version: Some("20".into()),
            },
        }],
        generation: Some(1),
        fenced_at_secs: Some(1_000),
        target_uid: Some("uid-dep-1".into()),
        target_generation: Some(3),
    };
    let plan_json = serde_json::to_string(&plan).expect("plan json");
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["metadata"]["generation"] = json!(3);
        dep["metadata"]["annotations"] = json!({
            DEFAULT_PAUSE_ANNOTATION: "true",
            FENCED_BY_ANNOTATION: "apps/demo",
            PRE_FENCE_REPLICAS_ANNOTATION: "2",
            FENCE_PLAN_ANNOTATION: plan_json,
        });
        dep["spec"]["replicas"] = json!(0);
        dep["status"] = json!({
            "observedGeneration": 3,
            "replicas": 0,
            "updatedReplicas": 0,
            "availableReplicas": 0,
            "terminatingReplicas": 0
        });
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "resourceVersion": "20"},
                "status": {"phase": "Ready"}
            }),
        );
        // Simulate `/status` subresource disappearing on a still-live object.
        st.widget_status_subresource_404 = true;
        let spec: CupelSpec = serde_json::from_value(json!({
            "targetRef": target_ref(),
            "mode": AssayMode::Remediate,
            "prodQuietPeriodSeconds": 15,
            "oracleQuietPeriodSeconds": 15,
            "maxSettleTimeoutSeconds": 180
        }))
        .expect("spec");
        let mut cupel = Cupel::new("demo", spec);
        cupel.metadata = ObjectMeta {
            name: Some("demo".into()),
            namespace: Some("apps".into()),
            uid: Some("cupel-uid-1".into()),
            generation: Some(1),
            resource_version: Some("1".into()),
            finalizers: Some(vec![FINALIZER_NAME.into()]),
            ..Default::default()
        };
        cupel.status = Some(CupelStatus {
            phase: CupelPhase::Remediating,
            observed_generation: Some(1),
            ..Default::default()
        });
        st.cupels.insert(
            ("apps".into(), "demo".into()),
            serde_json::to_value(&cupel).expect("cupel json"),
        );
    }

    let mut port = KubeClusterPort::with_clock(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
        clock,
    );
    let mut sandboxes = InMemorySandboxBackend::default();
    let outcome = reconcile_cupel("apps", "demo", &mut port, &mut sandboxes)
        .expect("drive_active_fence must abort cleanly rather than strand Deployment at 0");
    assert_eq!(outcome, ReconcileOutcome::RequeueAfterSecs(300));

    let st = state.lock().expect("lock");
    let dep = &st.deployments[&("apps".into(), "demo-op".into())];
    assert_eq!(
        dep.pointer("/spec/replicas").and_then(Value::as_i64),
        Some(2),
        "Deployment replicas must be restored to pre-fence count"
    );
    assert!(
        dep.pointer("/metadata/annotations")
            .and_then(|a| a.get(FENCED_BY_ANNOTATION))
            .is_none(),
        "fenced-by annotation must be cleared after abort"
    );
    let cupel: Cupel = serde_json::from_value(st.cupels[&("apps".into(), "demo".into())].clone())
        .expect("cupel decode");
    let reason = cupel
        .status
        .and_then(|s| s.conditions.into_iter().find(|c| c.type_ == "Ready"))
        .map(|c| c.reason);
    assert_eq!(reason.as_deref(), Some("ScrubAbandoned"));
    assert!(
        !port.resource_meta.lock().expect("lock").contains_key(&(
            "example.org".into(),
            "v1".into(),
            "widgets".into()
        )),
        "widgets discovery cache must be invalidated on 404 write-endpoint drift"
    );
}

#[test]
fn strip_object_status_detects_ignored_status_write_and_invalidates_cache() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["spec"]["replicas"] = json!(0);
        dep["metadata"]["annotations"] = json!({
            FENCED_BY_ANNOTATION: "apps/demo",
            FENCE_PLAN_ANNOTATION: r#"{"assayId":"assay-1","actions":[],"scrubCompleted":false,"targetUid":"uid-dep-1","targetGeneration":2}"#,
        });
        // Cache CRD as statusless (no widgets/status entry).
        st.group_resources.insert(
            "/apis/example.org/v1".into(),
            (
                StatusCode::OK,
                json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "example.org/v1",
                    "resources": [
                        {"name": "widgets", "namespaced": true, "kind": "Widget", "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}
                    ]
                }),
            ),
        );
        st.widgets.insert(
            ("apps".into(), "w-echo".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w-echo", "namespace": "apps", "uid": "w-echo-uid", "resourceVersion": "5"},
                "spec": {"size": 1},
                "status": {"phase": "Stale"}
            }),
        );
    }

    let svc = {
        let st_arc = Arc::clone(&state);
        service_fn(move |req: Request<Body>| {
            let st_arc = Arc::clone(&st_arc);
            async move {
                let method = req.method().to_string();
                let path = req.uri().path().to_string();
                let query = req.uri().query().map(str::to_string);
                let body_bytes = req.into_body().collect().await.expect("collect").to_bytes();
                let mut st = st_arc.lock().expect("lock");
                st.requests.push(RecordedRequest {
                    method: method.clone(),
                    path: path.clone(),
                    query: query.clone(),
                    impersonate_user: None,
                    impersonate_groups: Vec::new(),
                });
                // Simulate CRD that gained `/status` before remediation: main PUT returns 200 OK
                // echoing the original object with untouched `status`.
                if (method == "PUT" || method == "PATCH")
                    && path == "/apis/example.org/v1/namespaces/apps/widgets/w-echo"
                {
                    let untouched = st.widgets[&("apps".into(), "w-echo".into())].clone();
                    return Ok::<_, std::convert::Infallible>(json_response(
                        StatusCode::OK,
                        &untouched,
                    ));
                }
                let (code, val) =
                    route_cluster(&mut st, &method, &path, query.as_deref(), &body_bytes);
                Ok::<_, std::convert::Infallible>(json_response(code, &val))
            }
        })
    };
    let client = {
        let _guard = rt.handle().enter();
        kube::Client::new(svc, "apps")
    };
    let mut port = KubeClusterPort::new(
        client,
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let guard = ScrubTargetGuard {
        expected: TargetExpectedRevision::new("uid-dep-1", 2),
        fenced_by: "apps/demo".into(),
        assay_id: Some("assay-1".into()),
    };
    let w_key = ObjectKey::namespaced(
        GvrSelector::new("example.org", "v1", "widgets"),
        "apps",
        "w-echo",
    );
    let rule = StatusStripRule::whole_status(w_key.gvr.clone());
    let pre = ObjectPreconditions {
        uid: Some("w-echo-uid".into()),
        resource_version: Some("5".into()),
    };

    let err = port
        .strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            std::slice::from_ref(&rule),
            &pre,
        )
        .expect_err("200 OK echoing untouched status must fail with Conflict");
    assert!(
        matches!(err, PortError::Conflict(_)),
        "expected Conflict, got {err:?}"
    );
    let meta_key = ("example.org".into(), "v1".into(), "widgets".into());
    assert!(
        !port
            .resource_meta
            .lock()
            .expect("lock")
            .contains_key(&meta_key),
        "cached resource_meta must be invalidated when status strip write leaves stripped fields intact"
    );

    let disc_before = state
        .lock()
        .expect("lock")
        .requests
        .iter()
        .filter(|r| r.method == "GET" && r.path == "/apis/example.org/v1")
        .count();
    let err2 = port
        .strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &w_key,
            std::slice::from_ref(&rule),
            &pre,
        )
        .expect_err("second call should re-run discovery and still detect untouched status");
    assert!(matches!(err2, PortError::Conflict(_)));
    let disc_after = state
        .lock()
        .expect("lock")
        .requests
        .iter()
        .filter(|r| r.method == "GET" && r.path == "/apis/example.org/v1")
        .count();
    assert_eq!(
        disc_after,
        disc_before + 1,
        "next strip_object_status call must re-fetch /apis/example.org/v1 after invalidation"
    );
}

#[test]
fn first_fence_on_zero_replica_deployment_advances_generation_and_restores_zero() {
    use cupeler_core::snapshot::ClusterSnapshot;
    use cupeler_sandbox::backend::{InMemorySandboxBackend, ShadowPollStatus};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        seed_demo_rbac(&mut st);
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        // Previously unfenced zero-replica Deployment at generation 1.
        dep["metadata"]["generation"] = json!(1);
        dep["spec"]["replicas"] = json!(0);
        dep["status"] = json!({
            "observedGeneration": 1,
            "replicas": 0,
            "updatedReplicas": 0,
            "availableReplicas": 0,
            "terminatingReplicas": 0
        });
        st.services.insert(
            ("apps".into(), "orphan".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "orphan",
                    "namespace": "apps",
                    "uid": "svc-orphan-1",
                    "resourceVersion": "7",
                    "ownerReferences": [{
                        "apiVersion": "example.org/v1",
                        "kind": "Widget",
                        "name": "gone",
                        "uid": "gone-uid",
                        "controller": true
                    }],
                    "managedFields": [{"manager": "demo-op", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"ports": [{"port": 80}]}
            }),
        );
        let spec: CupelSpec = serde_json::from_value(json!({
            "targetRef": target_ref(),
            "mode": AssayMode::Remediate,
            "prodQuietPeriodSeconds": 10,
            "oracleQuietPeriodSeconds": 10,
            "maxSettleTimeoutSeconds": 180,
            "discovery": { "fieldManagers": ["demo-op"] }
        }))
        .expect("spec");
        let mut cupel = Cupel::new("demo", spec);
        cupel.metadata = ObjectMeta {
            name: Some("demo".into()),
            namespace: Some("apps".into()),
            uid: Some("cupel-uid-1".into()),
            generation: Some(1),
            resource_version: Some("1".into()),
            ..Default::default()
        };
        st.cupels.insert(
            ("apps".into(), "demo".into()),
            serde_json::to_value(&cupel).expect("cupel json"),
        );
    }

    let mut port = KubeClusterPort::with_clock(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
        clock,
    );
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    // Pass 1: finalize
    reconcile_cupel("apps", "demo", &mut port, &mut sandboxes).expect("finalize");
    // Pass 2: initial observation frame (t=1000)
    reconcile_cupel("apps", "demo", &mut port, &mut sandboxes).expect("obs 1");
    // Pass 3: quiet observation frame (t=1015) -> provisions sandbox (InMemory returns Quiescent)
    // -> detects orphan -> fences zero-replica Deployment (gen 1 -> 2).
    now.store(1_015, Ordering::SeqCst);
    assert_eq!(
        reconcile_cupel("apps", "demo", &mut port, &mut sandboxes).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    {
        let st = state.lock().expect("lock");
        let dep = &st.deployments[&("apps".into(), "demo-op".into())];
        assert_eq!(
            dep.pointer("/metadata/generation").and_then(Value::as_i64),
            Some(2),
            "first fence on zero-replica Deployment must advance metadata.generation from 1 to 2"
        );
        let plan_raw = dep
            .pointer("/metadata/annotations")
            .and_then(|a| a.get(FENCE_PLAN_ANNOTATION))
            .and_then(Value::as_str)
            .expect("fence plan");
        let plan: crate::port::PersistedFencePlan =
            serde_json::from_str(plan_raw).expect("plan decode");
        assert_eq!(plan.target_generation, Some(2));
    }
    // Seed a learned (non-explicit) field manager pinned to the post-fence generation
    // so Pass 4/5 verify preservation across drain -> scrub -> mark_scrub_completed -> unfence.
    {
        let mut st = state.lock().expect("lock");
        let cupel = st
            .cupels
            .get_mut(&("apps".into(), "demo".into()))
            .expect("cupel");
        cupel["status"]["observedFieldManagers"] = json!(["learned-op"]);
        cupel["status"]["observedManagersTargetUid"] = json!("uid-dep-1");
        cupel["status"]["observedManagersTargetGeneration"] = json!(2);
    }
    // Pass 4: before Deployment controller observes gen=2, drive_active_fence waits for drain.
    assert_eq!(
        reconcile_cupel("apps", "demo", &mut port, &mut sandboxes).expect("wait drain"),
        ReconcileOutcome::RequeueAfterSecs(2)
    );
    state
        .lock()
        .expect("lock")
        .deployments
        .get_mut(&("apps".into(), "demo-op".into()))
        .expect("dep")["status"]["observedGeneration"] = json!(2);

    // Pass 5: drive_active_fence sees matching gen=2, drains (0 pods), deletes orphan, unfences to 0.
    let scrub_outcome = reconcile_cupel("apps", "demo", &mut port, &mut sandboxes).expect("scrub");
    assert_eq!(scrub_outcome, ReconcileOutcome::RequeueAfterSecs(10));
    let st = state.lock().expect("lock");
    assert!(
        !st.services.contains_key(&("apps".into(), "orphan".into())),
        "orphan service must be deleted"
    );
    let dep = &st.deployments[&("apps".into(), "demo-op".into())];
    assert_eq!(
        dep.pointer("/spec/replicas").and_then(Value::as_i64),
        Some(0)
    );
    assert!(
        dep.pointer("/metadata/annotations")
            .and_then(|a| a.get(FENCED_BY_ANNOTATION))
            .is_none()
    );
    let post_unfence_gen = dep
        .pointer("/metadata/generation")
        .and_then(Value::as_i64)
        .expect("post-unfence generation");
    // gen 1 -> 2 (apply_target_fence) -> 3 (mark_target_scrub_completed) -> 4 (unfence_and_restart_target)
    assert_eq!(post_unfence_gen, 4);
    let cupel_status = &st.cupels[&("apps".into(), "demo".into())]["status"];
    assert_eq!(
        cupel_status
            .get("observedFieldManagers")
            .and_then(Value::as_array)
            .map(|arr| { arr.iter().filter_map(Value::as_str).collect::<Vec<&str>>() }),
        Some(vec!["learned-op"]),
        "observedFieldManagers must survive fence -> scrub -> mark_scrub_completed -> unfence"
    );
    assert_eq!(
        cupel_status
            .get("observedManagersTargetGeneration")
            .and_then(Value::as_i64),
        Some(post_unfence_gen),
        "observedManagersTargetGeneration must track post-unfence Deployment generation"
    );
}

#[test]
fn observation_frames_cap_plus_one_round_robin_makes_eventual_progress() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let cap = 4usize;
    let total_scopes = cap + 1;
    let port = KubeClusterPort::with_clock(
        make_client(state, rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig {
            max_observation_scopes: cap,
            ..Default::default()
        },
        clock,
    );

    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let footprints: Vec<DiscoveredFootprint> = (0..total_scopes)
        .map(|i| {
            let mut fp = DiscoveredFootprint::default();
            fp.input_gvrs.insert(cm_gvr.clone());
            fp.input_scopes.insert(
                cm_gvr.clone(),
                ResourceScope::from_namespace(Some(&format!("rr-{i}"))),
            );
            fp
        })
        .collect();

    let mut max_len_by_scope = vec![0usize; total_scopes];
    for pass in 0..8u64 {
        now.store(1_000 + pass * 10, Ordering::SeqCst);
        for (idx, fp) in footprints.iter().enumerate() {
            let frames = port
                .observation_frames("apps", &target_ref(), fp, None)
                .expect("rr frames");
            max_len_by_scope[idx] = max_len_by_scope[idx].max(frames.len());
            let guard = port.observation_history.lock().expect("lock");
            assert!(
                guard.len() <= cap,
                "resident observation cache must stay bounded at max_observation_scopes={cap}"
            );
            assert!(
                guard.waiting.len() <= cap,
                "waiting queue must stay bounded at max_observation_scopes={cap}"
            );
        }
    }

    for (idx, max_len) in max_len_by_scope.iter().enumerate() {
        assert!(
            *max_len >= 2,
            "scope rr-{idx} starved under cap+1 round-robin (max retained frames = {max_len})"
        );
    }
}

#[test]
fn observation_frames_two_cap_plus_one_stable_round_robin_all_quiescent() {
    use cupeler_core::quiescence::{
        QuiescenceAttribution, QuiescenceVerdict, evaluate_quiescence_with_attribution,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let cap = 4usize;
    let total_scopes = 2 * cap + 1;
    let port = KubeClusterPort::with_clock(
        make_client(state, rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig {
            max_observation_scopes: cap,
            ..Default::default()
        },
        clock,
    );

    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let footprints: Vec<DiscoveredFootprint> = (0..total_scopes)
        .map(|i| {
            let mut fp = DiscoveredFootprint::default();
            fp.input_gvrs.insert(cm_gvr.clone());
            fp.input_scopes.insert(
                cm_gvr.clone(),
                ResourceScope::from_namespace(Some(&format!("rr2-{i}"))),
            );
            fp
        })
        .collect();

    let attr = QuiescenceAttribution::default();
    let mut reached_quiescent = vec![false; total_scopes];
    for pass in 0..12u64 {
        now.store(1_000 + pass * 10, Ordering::SeqCst);
        for (idx, fp) in footprints.iter().enumerate() {
            let frames = port
                .observation_frames("apps", &target_ref(), fp, None)
                .expect("rr2 frames");
            if matches!(
                evaluate_quiescence_with_attribution(&frames, 30, 3, &attr, None),
                QuiescenceVerdict::Quiescent { .. }
            ) {
                reached_quiescent[idx] = true;
            }
            let guard = port.observation_history.lock().expect("lock");
            assert!(
                guard.len() <= cap,
                "resident observation cache must stay bounded at max_observation_scopes={cap}"
            );
            assert!(
                guard.waiting.len() <= cap,
                "waiting map must stay bounded at max_observation_scopes={cap}"
            );
        }
    }

    for (idx, ok) in reached_quiescent.iter().enumerate() {
        assert!(
            *ok,
            "scope rr2-{idx} failed to reach Quiescent under 2*cap+1 round-robin"
        );
    }
}

#[test]
fn observation_frames_two_cap_oscillating_round_robin_all_hot_loop() {
    use cupeler_core::quiescence::{
        QuiescenceAttribution, QuiescenceVerdict, evaluate_quiescence_with_attribution,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let cap = 4usize;
    let total_scopes = 2 * cap;
    let port = KubeClusterPort::with_clock(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig {
            max_observation_scopes: cap,
            ..Default::default()
        },
        clock,
    );

    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let footprints: Vec<DiscoveredFootprint> = (0..total_scopes)
        .map(|i| {
            let mut fp = DiscoveredFootprint::default();
            fp.input_gvrs.insert(cm_gvr.clone());
            fp.input_scopes.insert(
                cm_gvr.clone(),
                ResourceScope::from_namespace(Some(&format!("osc-{i}"))),
            );
            fp
        })
        .collect();

    let mut target_managers = BTreeSet::new();
    target_managers.insert("demo-op".to_string());
    let attr = QuiescenceAttribution {
        target_managers: Some(&target_managers),
        ..Default::default()
    };

    let mut detected_hot_loop = vec![false; total_scopes];
    for pass in 0..8u64 {
        now.store(1_000 + pass * 10, Ordering::SeqCst);
        for (idx, fp) in footprints.iter().enumerate() {
            let ns = format!("osc-{idx}");
            let name = format!("cm-{idx}");
            state.lock().expect("lock").configmaps.insert(
                (ns.clone(), name.clone()),
                json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": name,
                        "namespace": ns,
                        "uid": format!("uid-{idx}"),
                        "generation": 1,
                        "resourceVersion": (pass + 1).to_string(),
                        "managedFields": [{"manager": "demo-op", "operation": "Update"}]
                    }
                }),
            );
            let frames = port
                .observation_frames("apps", &target_ref(), fp, None)
                .expect("osc frames");
            if matches!(
                evaluate_quiescence_with_attribution(&frames, 30, 3, &attr, None),
                QuiescenceVerdict::SingleControllerHotLoop { .. }
            ) {
                detected_hot_loop[idx] = true;
            }
            let guard = port.observation_history.lock().expect("lock");
            assert!(
                guard.len() <= cap,
                "resident observation cache must stay bounded at max_observation_scopes={cap}"
            );
            assert!(
                guard.waiting.len() <= cap,
                "waiting map must stay bounded at max_observation_scopes={cap}"
            );
        }
    }

    for (idx, detected) in detected_hot_loop.iter().enumerate() {
        assert!(
            *detected,
            "scope osc-{idx} failed to detect SingleControllerHotLoop under 2*cap round-robin"
        );
    }
}

#[test]
fn observation_frames_duplicate_polls_respect_quiet_period_before_rotation() {
    use cupeler_core::quiescence::{
        QuiescenceAttribution, QuiescenceVerdict, evaluate_quiescence_with_attribution,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(1_000));
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let cap = 4usize;
    let total_scopes = 2 * cap;
    let quiet_period = 30u64;
    let port = KubeClusterPort::with_clock(
        make_client(state, rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig {
            max_observation_scopes: cap,
            ..Default::default()
        },
        clock,
    );

    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let footprints: Vec<DiscoveredFootprint> = (0..total_scopes)
        .map(|i| {
            let mut fp = DiscoveredFootprint::default();
            fp.input_gvrs.insert(cm_gvr.clone());
            fp.input_scopes.insert(
                cm_gvr.clone(),
                ResourceScope::from_namespace(Some(&format!("dup-{i}"))),
            );
            fp
        })
        .collect();

    let attr = QuiescenceAttribution::default();
    let mut reached_quiescent = vec![false; total_scopes];
    let mut initial_keys = BTreeSet::new();
    for pass in 0..8u64 {
        let pass_ts = 1_000 + pass * 15;
        now.store(pass_ts, Ordering::SeqCst);
        for (idx, fp) in footprints.iter().enumerate() {
            for _dup in 0..2 {
                let frames = port
                    .observation_frames_with_quiet_period(
                        "apps",
                        &target_ref(),
                        fp,
                        None,
                        quiet_period,
                    )
                    .expect("dup frames");
                if let QuiescenceVerdict::Quiescent { quiet_secs } =
                    evaluate_quiescence_with_attribution(&frames, quiet_period, 3, &attr, None)
                {
                    assert!(
                        quiet_secs >= quiet_period,
                        "scope dup-{idx} settled early with quiet_secs={quiet_secs}"
                    );
                    reached_quiescent[idx] = true;
                }
                let guard = port.observation_history.lock().expect("lock");
                assert!(guard.len() <= cap);
                assert!(guard.waiting.len() <= cap);
            }
        }
        if pass == 0 {
            let guard = port.observation_history.lock().expect("lock");
            assert_eq!(guard.len(), cap);
            initial_keys = guard.entries.keys().cloned().collect();
        } else if pass == 1 {
            // At t=1015 (only 15s elapsed), scopes 0..4 already have 4 duplicate
            // samples each, yet MUST remain resident until 30s quiet time elapses.
            let guard = port.observation_history.lock().expect("lock");
            let current_keys: BTreeSet<_> = guard.entries.keys().cloned().collect();
            assert_eq!(
                current_keys, initial_keys,
                "resident scopes rotated early at t={pass_ts} on duplicate poll count"
            );
            for (k, entry) in &guard.entries {
                assert_eq!(entry.sample_count, 4, "key={k:?}");
                assert!(
                    entry.observed_quiet_secs < quiet_period,
                    "key={k:?} observed_quiet_secs={}",
                    entry.observed_quiet_secs
                );
            }
        }
        if reached_quiescent.iter().all(|&ok| ok) {
            break;
        }
    }

    for (idx, ok) in reached_quiescent.iter().enumerate() {
        assert!(
            *ok,
            "scope dup-{idx} failed to reach Quiescent under duplicate-poll 15s round-robin"
        );
    }
}

#[test]
fn observation_history_rotates_on_max_residency_and_churn_threshold() {
    let key = |s: &str| ("apps".into(), "op".into(), s.into());

    // 1. Stalled/continuously-resetting scope rotates at max_residency_secs = required_quiet + protect (150s for q=30, p=120).
    let mut cache = super::ObservationHistoryCache::default();
    let cap = 1;
    let entry = cache
        .get_or_admit_with_protect(key("stalled"), 1_000, cap, 120, 30)
        .expect("admitted");
    entry.sample_count = 4;
    entry.change_count = 0;
    entry.observed_quiet_secs = 0;
    assert!(
        cache
            .get_or_admit_with_protect(key("waiter"), 1_010, cap, 120, 30)
            .is_none()
    );
    assert!(
        cache
            .get_or_admit_with_protect(key("waiter"), 1_149, cap, 120, 30)
            .is_none(),
        "stalled entry must remain until max_residency_secs (150s)"
    );
    let evicted = cache
        .get_or_admit_with_protect(key("waiter"), 1_150, cap, 120, 30)
        .expect("waiter must rotate out stalled entry at max_residency_secs=150");
    assert_eq!(evicted.admitted_ts, 1_150);
    assert!(cache.entries.contains_key(&key("waiter")));
    assert!(!cache.entries.contains_key(&key("stalled")));

    // 2. Long quiet periods (q=1800 -> 2700s, q=3600 -> 4500s) allow q + protect_secs while actively polled.
    for (q, expected_residency) in [(1_800u64, 2_700u64), (3_600u64, 4_500u64)] {
        let mut long_cache = super::ObservationHistoryCache::default();
        let long_entry = long_cache
            .get_or_admit_with_protect(key("long-stalled"), 1_000, cap, 900, q)
            .expect("admitted");
        assert_eq!(long_entry.required_quiet_secs, q);
        assert_eq!(long_entry.max_residency_secs, expected_residency);
        long_entry.sample_count = 3;
        long_entry.change_count = 0;
        long_entry.observed_quiet_secs = 0;
        assert!(
            long_cache
                .get_or_admit_with_protect(key("waiter"), 1_010, cap, 900, 30)
                .is_none()
        );
        // Keep long-stalled actively polled (so stale_secs never triggers) while waiter stays fresh.
        let mut ts = 1_600;
        while ts < 1_000 + expected_residency {
            let e = long_cache
                .get_or_admit_with_protect(key("long-stalled"), ts, cap, 900, q)
                .expect("long-stalled still resident");
            e.observed_quiet_secs = 0;
            assert!(
                long_cache
                    .get_or_admit_with_protect(key("waiter"), ts + 10, cap, 900, 30)
                    .is_none()
            );
            ts += 600;
        }
        assert!(
            long_cache
                .get_or_admit_with_protect(
                    key("waiter"),
                    1_000 + expected_residency - 1,
                    cap,
                    900,
                    30
                )
                .is_none(),
            "long-stalled (q={q}) must remain resident before max_residency_secs={expected_residency}"
        );
        let evicted_long = long_cache
            .get_or_admit_with_protect(key("waiter"), 1_000 + expected_residency, cap, 900, 30)
            .expect("long-stalled must rotate at max_residency_secs = q + protect_secs");
        assert_eq!(evicted_long.admitted_ts, 1_000 + expected_residency);
    }

    // 2b. Idle multi-sample resident still evicts via stale_victim at <= 1800s,
    // and 1-sample cold_victim / waiting contender still expire at <= 900s.
    let mut idle_cache = super::ObservationHistoryCache::default();
    let idle = idle_cache
        .get_or_admit_with_protect(key("idle-multi"), 1_000, cap, 900, 3_600)
        .expect("admitted idle-multi");
    idle.sample_count = 3;
    idle.observed_quiet_secs = 0;
    assert!(
        idle_cache
            .get_or_admit_with_protect(key("waiter"), 2_799, cap, 900, 30)
            .is_none(),
        "idle multi-sample entry must stay until stale_secs=1800"
    );
    let evicted_idle = idle_cache
        .get_or_admit_with_protect(key("waiter"), 2_800, cap, 900, 30)
        .expect("idle multi-sample entry must evict at stale_secs=1800");
    assert_eq!(evicted_idle.admitted_ts, 2_800);

    let mut cold_cache = super::ObservationHistoryCache::default();
    let cold = cold_cache
        .get_or_admit_with_protect(key("cold-one"), 1_000, cap, 900, 3_600)
        .expect("admitted cold-one");
    cold.sample_count = 1;
    assert!(
        cold_cache
            .get_or_admit_with_protect(key("stale-waiter"), 1_000, cap, 900, 3_600)
            .is_none()
    );
    assert!(
        cold_cache
            .get_or_admit_with_protect(key("fresh-waiter"), 1_899, cap, 900, 30)
            .is_none(),
        "1-sample entry must stay protected before protect_secs=900"
    );
    let evicted_cold = cold_cache
        .get_or_admit_with_protect(key("fresh-waiter"), 1_900, cap, 900, 30)
        .expect("1-sample cold entry must evict at protect_secs=900");
    assert_eq!(evicted_cold.admitted_ts, 1_900);
    assert!(
        !cold_cache.waiting.contains_key(&key("stale-waiter")),
        "waiting contender must expire at protect_secs=900"
    );

    // 3. Faster Cupel sharing the same key cannot shorten required_quiet_secs or max_residency_secs.
    let mut shared_cache = super::ObservationHistoryCache::default();
    let slow = shared_cache
        .get_or_admit_with_protect(key("shared"), 1_000, cap, 900, 600)
        .expect("admitted slow");
    slow.sample_count = 3;
    slow.observed_quiet_secs = 60;
    let same = shared_cache
        .get_or_admit_with_protect(key("shared"), 1_060, cap, 120, 30)
        .expect("hit fast");
    assert_eq!(same.required_quiet_secs, 600);
    assert_eq!(same.max_residency_secs, 1_500);
    assert!(
        shared_cache
            .get_or_admit_with_protect(key("other"), 1_061, cap, 120, 30)
            .is_none()
    );
    assert!(
        shared_cache
            .get_or_admit_with_protect(key("other"), 1_062, cap, 120, 30)
            .is_none(),
        "faster Cupel sharing key must not shorten slower Cupel's quiet requirement"
    );

    // 4. Oscillating scope (change_count >= 3) rotates immediately before quiet window.
    let mut osc_cache = super::ObservationHistoryCache::default();
    let osc = osc_cache
        .get_or_admit_with_protect(key("osc"), 1_000, cap, 900, 600)
        .expect("admitted");
    osc.sample_count = 4;
    osc.change_count = crate::reconciler::PROD_OSCILLATION_CHURN_THRESHOLD;
    osc.observed_quiet_secs = 0;
    assert!(
        osc_cache
            .get_or_admit_with_protect(key("next"), 1_005, cap, 120, 30)
            .is_none()
    );
    assert!(
        osc_cache
            .get_or_admit_with_protect(key("next"), 1_010, cap, 120, 30)
            .is_some(),
        "oscillating scope with change_count >= 3 must rotate immediately"
    );
}

#[test]
fn observation_history_protects_one_sample_entries_by_wall_clock() {
    let mut cache = super::ObservationHistoryCache::default();
    let cap = 2usize;
    let key = |s: &str| ("apps".to_string(), "demo-op".to_string(), s.to_string());

    // Admit two 1-sample resident scopes at t=1000.
    for s in ["a", "b"] {
        let entry = cache.get_or_admit(key(s), 1_000, cap).expect("admitted");
        entry.sample_count = 1;
    }

    // Flood with repeated misses before OBSERVATION_SCOPE_ONE_FRAME_PROTECT_SECS (120s).
    for i in 0..10u64 {
        let contender = format!("miss-{i}");
        assert!(
            cache
                .get_or_admit(key(&contender), 1_000 + i * 5, cap)
                .is_none()
        );
        assert!(
            cache
                .get_or_admit(key(&contender), 1_000 + i * 5 + 1, cap)
                .is_none()
        );
        assert!(cache.waiting.len() <= cap);
    }
    assert!(cache.entries.contains_key(&key("a")));
    assert!(cache.entries.contains_key(&key("b")));
    // First contenders were kept in waiting without FIFO pop on overflow.
    assert!(cache.waiting.contains_key(&key("miss-0")));
    assert!(cache.waiting.contains_key(&key("miss-1")));

    // At t=1120 (120s since a/b were seen), cold 1-sample entry becomes evictable
    // while miss-0 (t=1001, idle 119s) and miss-1 (t=1006, idle 114s) are still fresh.
    let admitted = cache
        .get_or_admit(key("late"), 1_120, cap)
        .expect("evicts expired 1-sample resident");
    admitted.sample_count = 1;
    assert_eq!(cache.len(), cap);
    assert!(cache.entries.contains_key(&key("late")));
    assert_eq!(cache.waiting.len(), cap);

    // At t=1126 (>=120s since miss-0 and miss-1), expired contenders are pruned.
    let admitted2 = cache
        .get_or_admit(key("late-2"), 1_126, cap)
        .expect("evicts remaining expired 1-sample resident");
    admitted2.sample_count = 1;
    assert_eq!(cache.len(), cap);
    assert!(cache.waiting.is_empty());
}

#[test]
fn observation_frames_rejects_multi_namespace_partial_404_without_polluting_history() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        st.widgets.insert(
            ("apps".into(), "w1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "apps", "uid": "w1-uid", "resourceVersion": "1"}
            }),
        );
        st.injected_errors.insert(
            (
                "GET".into(),
                "/apis/example.org/v1/namespaces/other/widgets".into(),
            ),
            status_err(404, "NotFound", "widgets disappeared"),
        );
    }
    let port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let widget_gvr = GvrSelector::new("example.org", "v1", "widgets");
    let mut fp = DiscoveredFootprint::default();
    fp.input_gvrs.insert(widget_gvr.clone());
    fp.input_scopes.insert(
        widget_gvr,
        ResourceScope::Namespaces(BTreeSet::from(["apps".into(), "other".into()])),
    );

    let err = port
        .observation_frames("apps", &target_ref(), &fp, None)
        .expect_err("multi-namespace partial 404 must fail");
    assert!(
        matches!(err, PortError::Transport(ref msg) if msg.contains("incomplete paginated/multi-namespace list")),
        "expected Transport error on multi-namespace partial 404, got {err:?}"
    );
    assert_eq!(
        port.observation_history.lock().expect("lock").len(),
        0,
        "partial multi-namespace scan must not be committed to observation_history"
    );
}

#[test]
fn observation_frames_returns_early_on_first_namespace_404() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        st.injected_errors.insert(
            (
                "GET".into(),
                "/apis/example.org/v1/namespaces/apps/widgets".into(),
            ),
            status_err(404, "NotFound", "widgets not served"),
        );
    }
    let port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let widget_gvr = GvrSelector::new("example.org", "v1", "widgets");
    let mut fp = DiscoveredFootprint::default();
    fp.input_gvrs.insert(widget_gvr.clone());
    fp.input_scopes.insert(
        widget_gvr,
        ResourceScope::Namespaces(BTreeSet::from(["apps".into(), "other".into()])),
    );

    let frames = port
        .observation_frames("apps", &target_ref(), &fp, None)
        .expect("first-namespace 404 must succeed as empty resource");
    assert_eq!(frames.len(), 1);
    assert!(frames[0].versions.is_empty());

    let widget_list_reqs: Vec<String> = state
        .lock()
        .expect("lock")
        .requests
        .iter()
        .filter(|r| r.method == "GET" && r.path.contains("/widgets"))
        .map(|r| r.path.clone())
        .collect();
    assert_eq!(
        widget_list_reqs,
        vec!["/apis/example.org/v1/namespaces/apps/widgets".to_string()],
        "must stop after first namespace 404 without probing remaining namespaces"
    );
}

#[test]
fn discovery_evicts_vanished_group_version_resource_meta() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        seed_demo_rbac(&mut st);
        st.group_resources.insert(
            "/apis/example.org/v1".into(),
            (
                StatusCode::OK,
                json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "example.org/v1",
                    "resources": [
                        {"name": "widgets", "namespaced": true, "kind": "Widget", "verbs": ["get", "list", "watch"]},
                        {"name": "widgets/status", "namespaced": true, "kind": "Widget", "verbs": ["get", "update"]},
                        {"name": "gadgets", "namespaced": true, "kind": "Gadget", "verbs": ["get", "list", "watch"]}
                    ]
                }),
            ),
        );
    }
    let port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let widgets_key = ("example.org".into(), "v1".into(), "widgets".into());
    let gadgets_key = ("example.org".into(), "v1".into(), "gadgets".into());
    let services_key = (String::new(), "v1".into(), "services".into());

    // Pass 1: caches both widgets and gadgets.
    port.inspect_target("apps", &target_ref())
        .expect("initial inspect");
    {
        let cache = port.resource_meta.lock().expect("lock");
        assert!(cache.contains_key(&widgets_key));
        assert!(cache.contains_key(&gadgets_key));
        assert!(cache.contains_key(&services_key));
    }

    // Pass 2: remove `gadgets` from `/apis/example.org/v1`.
    state.lock().expect("lock").group_resources.insert(
        "/apis/example.org/v1".into(),
        (
            StatusCode::OK,
            json!({
                "kind": "APIResourceList",
                "apiVersion": "v1",
                "groupVersion": "example.org/v1",
                "resources": [
                    {"name": "widgets", "namespaced": true, "kind": "Widget", "verbs": ["get", "list", "watch"]}
                ]
            }),
        ),
    );
    port.inspect_target("apps", &target_ref())
        .expect("inspect after resource removal");
    {
        let cache = port.resource_meta.lock().expect("lock");
        assert!(
            cache.contains_key(&widgets_key),
            "still-present resource must remain cached"
        );
        assert!(
            !cache.contains_key(&gadgets_key),
            "vanished resource must be evicted from resource_meta"
        );
    }

    // Pass 3: `/apis/example.org/v1` returns 404 in gvr_has_status_subresource for a sibling key.
    state.lock().expect("lock").group_resources.insert(
        "/apis/example.org/v1".into(),
        status_err(404, "NotFound", "gone"),
    );
    let missing = GvrSelector::new("example.org", "v1", "missing");
    let has_status = rt
        .block_on(port.gvr_has_status_subresource(&missing))
        .expect("404 in gvr_has_status_subresource returns false");
    assert!(!has_status);
    assert!(
        !port
            .resource_meta
            .lock()
            .expect("lock")
            .contains_key(&widgets_key),
        "404 from gvr_has_status_subresource must evict sibling (group, version, *) entries"
    );

    // Re-seed widgets, then verify discover_apis 404 on `/apis/example.org/v1` evicts it too.
    port.resource_meta.lock().expect("lock").insert(
        widgets_key.clone(),
        super::CachedResourceMeta {
            namespaced: true,
            kind: "Widget".into(),
            has_status_subresource: true,
        },
    );
    port.inspect_target("apps", &target_ref())
        .expect("inspect with 404 group/version");
    assert!(
        !port
            .resource_meta
            .lock()
            .expect("lock")
            .contains_key(&widgets_key),
        "404 from discover_apis must evict cached (group, version, *) entries"
    );

    // Verify `/api/v1` 404 in discover_apis evicts core v1 entries.
    state.lock().expect("lock").injected_errors.insert(
        ("GET".into(), "/api/v1".into()),
        status_err(404, "NotFound", "core v1 gone"),
    );
    let err = port
        .inspect_target("apps", &target_ref())
        .expect_err("/api/v1 404 must fail inspect_target");
    assert!(matches!(err, PortError::NotFound(_)), "got {err:?}");
    assert!(
        !port
            .resource_meta
            .lock()
            .expect("lock")
            .contains_key(&services_key),
        "404 from /api/v1 must evict cached core v1 entries"
    );
}

#[test]
fn strip_object_status_whole_status_accepts_empty_and_defaulted_status_responses() {
    use cupeler_sandbox::backend::InMemorySandboxBackend;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let response_overrides: Arc<Mutex<BTreeMap<String, Value>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        seed_demo_rbac(&mut st);
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["metadata"]["uid"] = json!("uid-dep-1");
        dep["metadata"]["generation"] = json!(2);
        dep["spec"]["replicas"] = json!(0);
        dep["status"] = json!({
            "observedGeneration": 2,
            "replicas": 0,
            "updatedReplicas": 0,
            "availableReplicas": 0,
            "terminatingReplicas": 0
        });
        dep["metadata"]["annotations"] = json!({
            FENCED_BY_ANNOTATION: "apps/demo",
            crate::port::PRE_FENCE_REPLICAS_ANNOTATION: "1",
            "cupeler.org/paused": "true",
            FENCE_PLAN_ANNOTATION: r#"{"assayId":"assay-1","actions":[],"scrubCompleted":false,"generation":1,"fencedAtSecs":1000,"targetUid":"uid-dep-1","targetGeneration":2}"#,
        });
        // Seed a real CRD with OpenAPI v3 default status.phase = "Default".
        st.crds.insert(
            "widgets.example.org".into(),
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "widgets.example.org"},
                "spec": {
                    "group": "example.org",
                    "names": {"kind": "Widget", "plural": "widgets", "singular": "widget"},
                    "scope": "Namespaced",
                    "versions": [{
                        "name": "v1",
                        "served": true,
                        "storage": true,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "properties": {
                                    "status": {
                                        "type": "object",
                                        "default": {},
                                        "properties": {
                                            "phase": {"type": "string", "default": "Default"}
                                        }
                                    }
                                }
                            }
                        }
                    }]
                }
            }),
        );
        // Register widgets WITH a /status subresource.
        st.group_resources.insert(
            "/apis/example.org/v1".into(),
            (
                StatusCode::OK,
                json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "example.org/v1",
                    "resources": [
                        {"name": "widgets", "namespaced": true, "kind": "Widget", "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
                        {"name": "widgets/status", "namespaced": true, "kind": "Widget", "verbs": ["get", "update", "patch"]}
                    ]
                }),
            ),
        );
        for (name, status_val) in [
            ("w-empty-obj", json!({})),
            ("w-null", Value::Null),
            ("w-zero-nested", json!({"loadBalancer": {}})),
            ("w-ret-lb", json!({"phase": "Ready"})),
            ("w-ret-empty", json!({"phase": "Ready"})),
            ("w-ret-null", json!({"phase": "Ready"})),
            ("w-ret-default", json!({"phase": "Ready"})),
            ("w-ret-mutated", json!({"phase": "Ready"})),
            ("w-ext-mutated", json!({"phase": "Mutated"})),
            ("w-ret-same", json!({"phase": "Ready"})),
            ("w-orphan", json!({})),
        ] {
            let rv = if name == "w-ext-mutated" { "6" } else { "5" };
            st.widgets.insert(
                ("apps".into(), name.into()),
                json!({
                    "apiVersion": "example.org/v1",
                    "kind": "Widget",
                    "metadata": {"name": name, "namespace": "apps", "uid": format!("{name}-uid"), "resourceVersion": rv},
                    "spec": {"size": 1},
                    "status": status_val
                }),
            );
        }
        let mut ov = response_overrides.lock().expect("lock");
        ov.insert("w-ret-lb".into(), json!({"loadBalancer": {}}));
        ov.insert("w-ret-empty".into(), json!({}));
        ov.insert("w-ret-null".into(), Value::Null);
        ov.insert("w-ret-default".into(), json!({"phase": "Default"}));
        ov.insert("w-ret-mutated".into(), json!({"phase": "Mutated"}));
        ov.insert("w-ret-same".into(), json!({"phase": "Ready"}));
    }

    let svc = {
        let st_arc = Arc::clone(&state);
        let ov_arc = Arc::clone(&response_overrides);
        service_fn(move |req: Request<Body>| {
            let st_arc = Arc::clone(&st_arc);
            let ov_arc = Arc::clone(&ov_arc);
            async move {
                let method = req.method().to_string();
                let path = req.uri().path().to_string();
                let query = req.uri().query().map(str::to_string);
                let body_bytes = req.into_body().collect().await.expect("collect").to_bytes();
                let mut st = st_arc.lock().expect("lock");
                st.requests.push(RecordedRequest {
                    method: method.clone(),
                    path: path.clone(),
                    query: query.clone(),
                    impersonate_user: None,
                    impersonate_groups: Vec::new(),
                });
                if method == "PUT"
                    && let Some(rest) =
                        path.strip_prefix("/apis/example.org/v1/namespaces/apps/widgets/")
                    && let Some(name) = rest.strip_suffix("/status")
                {
                    let ov = ov_arc.lock().expect("lock");
                    if let Some(returned_status) = ov.get(name) {
                        let key = ("apps".into(), name.into());
                        let mut obj = st.widgets[&key].clone();
                        obj["status"] = returned_status.clone();
                        obj["metadata"]["resourceVersion"] = json!("6");
                        // Persist server-defaulted state and bumped rv into mock cluster.
                        st.widgets.insert(key, obj.clone());
                        return Ok::<_, std::convert::Infallible>(json_response(
                            StatusCode::OK,
                            &obj,
                        ));
                    }
                }
                let (code, val) =
                    route_cluster(&mut st, &method, &path, query.as_deref(), &body_bytes);
                Ok::<_, std::convert::Infallible>(json_response(code, &val))
            }
        })
    };
    let client = {
        let _guard = rt.handle().enter();
        kube::Client::new(svc, "apps")
    };
    let now = Arc::new(AtomicU64::new(1_010));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let mut port = KubeClusterPort::with_clock(
        client,
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
        clock,
    );
    let guard = ScrubTargetGuard {
        expected: TargetExpectedRevision::new("uid-dep-1", 2),
        fenced_by: "apps/demo".into(),
        assay_id: Some("assay-1".into()),
    };
    let gvr = GvrSelector::new("example.org", "v1", "widgets");
    let rule = StatusStripRule::whole_status(gvr.clone());

    // Pre-write recursively empty `.status` values return Ok(()) without any PUT/PATCH
    // (even when preconditions.resource_version does not match!).
    for name in ["w-empty-obj", "w-null", "w-zero-nested"] {
        let key = ObjectKey::namespaced(gvr.clone(), "apps", name);
        let stale_pre = ObjectPreconditions {
            uid: Some(format!("{name}-uid")),
            resource_version: Some("999".into()),
        };
        port.strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &key,
            std::slice::from_ref(&rule),
            &stale_pre,
        )
        .expect("recursively empty status must be a no-op");
    }
    assert!(
        state
            .lock()
            .expect("lock")
            .requests
            .iter()
            .all(|r| r.method != "PUT" && r.method != "PATCH"),
        "pre-write recursively empty status must not issue PUT or PATCH"
    );

    // Post-write `/status` returning Go zero-value sub-struct, empty object, null, or the
    // declared CRD OpenAPI v3 default must succeed.
    for name in ["w-ret-lb", "w-ret-empty", "w-ret-null", "w-ret-default"] {
        let key = ObjectKey::namespaced(gvr.clone(), "apps", name);
        let pre = ObjectPreconditions {
            uid: Some(format!("{name}-uid")),
            resource_version: Some("5".into()),
        };
        port.strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &key,
            std::slice::from_ref(&rule),
            &pre,
        )
        .unwrap_or_else(|err| panic!("{name} must succeed, got {err:?}"));
    }

    // Replay a 2-action scrub plan after simulated crash post-PUT `/status` (where
    // `w-ret-default` now has server-defaulted status `{"phase":"Default"}` and rv "6")
    // before `mark_target_scrub_completed`: StripStatus must no-op without rv conflict
    // and the second DeleteObject action must execute cleanly.
    {
        let mut st = state.lock().expect("lock");
        let plan_json = serde_json::to_string(&crate::port::PersistedFencePlan {
            assay_id: Some("assay-1".into()),
            actions: vec![
                crate::port::PersistedScrubAction::StripStatus {
                    key: ObjectKey::namespaced(gvr.clone(), "apps", "w-ret-default"),
                    rules: vec![rule.clone()],
                    preconditions: ObjectPreconditions {
                        uid: Some("w-ret-default-uid".into()),
                        resource_version: Some("5".into()),
                    },
                },
                crate::port::PersistedScrubAction::DeleteObject {
                    key: ObjectKey::namespaced(gvr.clone(), "apps", "w-orphan"),
                    preconditions: ObjectPreconditions {
                        uid: Some("w-orphan-uid".into()),
                        resource_version: Some("5".into()),
                    },
                },
            ],
            scrub_completed: false,
            generation: Some(1),
            fenced_at_secs: Some(1_000),
            target_uid: Some("uid-dep-1".into()),
            target_generation: Some(2),
        })
        .expect("plan json");
        st.deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep")["metadata"]["annotations"][FENCE_PLAN_ANNOTATION] = json!(plan_json);
        let spec: CupelSpec = serde_json::from_value(json!({
            "targetRef": target_ref(),
            "mode": AssayMode::Remediate,
            "prodQuietPeriodSeconds": 10,
            "oracleQuietPeriodSeconds": 10,
            "maxSettleTimeoutSeconds": 180
        }))
        .expect("spec");
        let mut cupel = Cupel::new("demo", spec);
        cupel.metadata = ObjectMeta {
            name: Some("demo".into()),
            namespace: Some("apps".into()),
            uid: Some("cupel-uid-1".into()),
            generation: Some(1),
            resource_version: Some("1".into()),
            finalizers: Some(vec!["cupeler.org/finalizer".into()]),
            ..Default::default()
        };
        cupel.status = Some(cupeler_types::CupelStatus {
            phase: cupeler_types::CupelPhase::Remediating,
            ..Default::default()
        });
        st.cupels.insert(
            ("apps".into(), "demo".into()),
            serde_json::to_value(&cupel).expect("cupel json"),
        );
        st.requests.clear();
    }
    let mut sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel("apps", "demo", &mut port, &mut sandboxes).expect("replay scrub plan");
    {
        let st = state.lock().expect("lock");
        assert!(
            !st.widgets.contains_key(&("apps".into(), "w-orphan".into())),
            "second scrub action (DeleteObject) must execute after defaulted StripStatus replay"
        );
        assert!(
            st.requests
                .iter()
                .all(|r| !(r.method == "PUT" && r.path.contains("/w-ret-default/status"))),
            "replaying StripStatus against server-defaulted status must no-op without PUT"
        );
        // Restore fence annotation for the negative assertions below.
        drop(st);
    }
    {
        let mut st = state.lock().expect("lock");
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["metadata"]["generation"] = json!(2);
        dep["spec"]["replicas"] = json!(0);
        dep["metadata"]["annotations"] = json!({
            FENCED_BY_ANNOTATION: "apps/demo",
            FENCE_PLAN_ANNOTATION: r#"{"assayId":"assay-1","actions":[],"scrubCompleted":false,"targetUid":"uid-dep-1","targetGeneration":2}"#,
        });
    }

    let meta_key = ("example.org".into(), "v1".into(), "widgets".into());

    // 1. Pre-write unrelated non-default status mutation at bumped rv must fail Conflict.
    let ext_key = ObjectKey::namespaced(gvr.clone(), "apps", "w-ext-mutated");
    let ext_pre = ObjectPreconditions {
        uid: Some("w-ext-mutated-uid".into()),
        resource_version: Some("5".into()),
    };
    let err = port
        .strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &ext_key,
            std::slice::from_ref(&rule),
            &ext_pre,
        )
        .expect_err("unrelated non-default status at bumped rv must fail Conflict");
    assert!(matches!(err, PortError::Conflict(_)), "got {err:?}");

    // 2. Post-write `/status` returning a non-default status different from original must fail
    // Conflict and invalidate cached resource_meta & crd_status_defaults.
    let mut_key = ObjectKey::namespaced(gvr.clone(), "apps", "w-ret-mutated");
    let mut_pre = ObjectPreconditions {
        uid: Some("w-ret-mutated-uid".into()),
        resource_version: Some("5".into()),
    };
    let err = port
        .strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &mut_key,
            std::slice::from_ref(&rule),
            &mut_pre,
        )
        .expect_err("non-default mutated /status response must fail with Conflict");
    assert!(matches!(err, PortError::Conflict(_)), "got {err:?}");
    assert!(
        !port
            .resource_meta
            .lock()
            .expect("lock")
            .contains_key(&meta_key),
        "resource_meta must be invalidated when /status returns non-default status"
    );
    assert!(
        !port
            .crd_status_defaults
            .lock()
            .expect("lock")
            .contains_key(&meta_key),
        "crd_status_defaults must be invalidated when /status returns non-default status"
    );

    // 3. Post-write `/status` echoing the identical non-empty status must still fail Conflict.
    let same_key = ObjectKey::namespaced(gvr.clone(), "apps", "w-ret-same");
    let same_pre = ObjectPreconditions {
        uid: Some("w-ret-same-uid".into()),
        resource_version: Some("5".into()),
    };
    let err = port
        .strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &same_key,
            std::slice::from_ref(&rule),
            &same_pre,
        )
        .expect_err("identical non-empty /status response must fail with Conflict");
    assert!(matches!(err, PortError::Conflict(_)), "got {err:?}");
    assert!(
        !port
            .resource_meta
            .lock()
            .expect("lock")
            .contains_key(&meta_key),
        "resource_meta must be invalidated when /status echoes identical non-empty status"
    );

    // 4. With a CRD that declares NO default, returning {"phase": "Default"} must fail Conflict.
    {
        let mut st = state.lock().expect("lock");
        st.crds.insert(
            "widgets.example.org".into(),
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "widgets.example.org"},
                "spec": {
                    "group": "example.org",
                    "names": {"kind": "Widget", "plural": "widgets", "singular": "widget"},
                    "scope": "Namespaced",
                    "versions": [{
                        "name": "v1",
                        "served": true,
                        "storage": true,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "properties": {
                                    "status": {
                                        "type": "object",
                                        "properties": {
                                            "phase": {"type": "string"}
                                        }
                                    }
                                }
                            }
                        }
                    }]
                }
            }),
        );
        st.widgets.insert(
            ("apps".into(), "w-no-crd-default".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w-no-crd-default", "namespace": "apps", "uid": "w-no-crd-default-uid", "resourceVersion": "5"},
                "spec": {"size": 1},
                "status": {"phase": "Ready"}
            }),
        );
        response_overrides
            .lock()
            .expect("lock")
            .insert("w-no-crd-default".into(), json!({"phase": "Default"}));
    }
    let no_def_key = ObjectKey::namespaced(gvr, "apps", "w-no-crd-default");
    let no_def_pre = ObjectPreconditions {
        uid: Some("w-no-crd-default-uid".into()),
        resource_version: Some("5".into()),
    };
    let err = port
        .strip_object_status(
            "apps",
            &target_ref(),
            &guard,
            &no_def_key,
            std::slice::from_ref(&rule),
            &no_def_pre,
        )
        .expect_err("response with status must fail Conflict when CRD has no default");
    assert!(matches!(err, PortError::Conflict(_)), "got {err:?}");
}

#[test]
fn drive_active_fence_resume_after_scrub_completed_preserves_managers_and_rejects_rollout() {
    use cupeler_sandbox::backend::InMemorySandboxBackend;

    let nonempty_actions_json = r#"[{"kind":"deleteObject","key":{"gvr":{"group":"","version":"v1","resource":"configmaps"},"namespace":"apps","name":"cm-stale"},"preconditions":{"uid":"cm-uid-1","resourceVersion":"1"}}]"#;

    let cases = [
        // Case A: real non-empty completed action (actions: [DeleteObject...], scrubCompleted: true, targetGeneration: 2).
        // Crash after mark_target_scrub_completed (2 -> 3) preserves managers (bumped to 4).
        (
            "nonempty-gen3-preserved",
            nonempty_actions_json,
            3,
            1,
            Some(vec!["demo-op"]),
            Some(4),
        ),
        // External rollout (gen 4 after scrub_completed) drops observedFieldManagers.
        (
            "nonempty-gen4-dropped",
            nonempty_actions_json,
            4,
            1,
            None,
            None,
        ),
        // Case B: empty plan (actions: [], scrubCompleted: true, targetGeneration: 2).
        // Unchanged target_gen == 2 preserves managers (bumped to 3 on unfence).
        (
            "empty-gen2-prev1-preserved",
            "[]",
            2,
            1,
            Some(vec!["demo-op"]),
            Some(3),
        ),
        (
            "empty-gen2-prev2-preserved",
            "[]",
            2,
            2,
            Some(vec!["demo-op"]),
            Some(3),
        ),
        // External edit bumping gen 2 -> 3 on empty plan MUST drop observedFieldManagers
        // for BOTH prev_gen == 1 and prev_gen == 2.
        ("empty-gen3-prev1-dropped", "[]", 3, 1, None, None),
        ("empty-gen3-prev2-dropped", "[]", 3, 2, None, None),
    ];

    for (label, actions_json, target_gen, prev_gen, expected_managers, expected_target_gen) in
        &cases
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let state = Arc::new(Mutex::new(MockClusterState::new()));
        {
            let mut st = state.lock().expect("lock");
            seed_demo_deployment(&mut st);
            seed_demo_rbac(&mut st);
            let dep = st
                .deployments
                .get_mut(&("apps".into(), "demo-op".into()))
                .expect("dep");
            dep["metadata"]["uid"] = json!("uid-dep-1");
            dep["metadata"]["generation"] = json!(target_gen);
            dep["spec"]["replicas"] = json!(0);
            dep["status"] = json!({
                "observedGeneration": target_gen,
                "replicas": 0,
                "updatedReplicas": 0,
                "availableReplicas": 0,
                "terminatingReplicas": 0
            });
            let plan_json = format!(
                r#"{{"assayId":"assay-1","actions":{actions_json},"scrubCompleted":true,"generation":1,"fencedAtSecs":1000,"targetUid":"uid-dep-1","targetGeneration":2}}"#
            );
            dep["metadata"]["annotations"] = json!({
                FENCED_BY_ANNOTATION: "apps/demo",
                crate::port::PRE_FENCE_REPLICAS_ANNOTATION: "1",
                "cupeler.org/paused": "true",
                FENCE_PLAN_ANNOTATION: plan_json,
            });
            let spec: CupelSpec = serde_json::from_value(json!({
                "targetRef": target_ref(),
                "mode": AssayMode::Remediate,
                "prodQuietPeriodSeconds": 10,
                "oracleQuietPeriodSeconds": 10,
                "maxSettleTimeoutSeconds": 180,
                "discovery": { "fieldManagers": ["demo-op"] }
            }))
            .expect("spec");
            let mut cupel = Cupel::new("demo", spec);
            cupel.metadata = ObjectMeta {
                name: Some("demo".into()),
                namespace: Some("apps".into()),
                uid: Some("cupel-uid-1".into()),
                generation: Some(1),
                resource_version: Some("1".into()),
                finalizers: Some(vec!["cupeler.org/finalizer".into()]),
                ..Default::default()
            };
            cupel.status = Some(cupeler_types::CupelStatus {
                phase: cupeler_types::CupelPhase::Remediating,
                observed_field_managers: vec!["demo-op".into()],
                observed_managers_target_uid: Some("uid-dep-1".into()),
                observed_managers_target_generation: Some(*prev_gen),
                ..Default::default()
            });
            st.cupels.insert(
                ("apps".into(), "demo".into()),
                serde_json::to_value(&cupel).expect("cupel json"),
            );
        }
        let now = Arc::new(AtomicU64::new(1_010));
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let mut port = KubeClusterPort::with_clock(
            make_client(Arc::clone(&state), rt.handle()),
            rt.handle().clone(),
            KubeClusterPortConfig::default(),
            clock,
        );
        let mut sandboxes = InMemorySandboxBackend::default();
        reconcile_cupel("apps", "demo", &mut port, &mut sandboxes).expect("resume");
        let st = state.lock().expect("lock");
        let cupel_status = &st.cupels[&("apps".into(), "demo".into())]["status"];
        let got_mgrs = cupel_status
            .get("observedFieldManagers")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect::<Vec<&str>>())
            .filter(|v| !v.is_empty());
        assert_eq!(got_mgrs, *expected_managers, "case={label}");
        assert_eq!(
            cupel_status
                .get("observedManagersTargetGeneration")
                .and_then(Value::as_i64),
            *expected_target_gen,
            "case={label}"
        );
    }
}

#[test]
fn observation_frames_long_quiet_period_cap_plus_one_progresses() {
    use cupeler_core::quiescence::{
        QuiescenceAttribution, QuiescenceVerdict, evaluate_quiescence_with_attribution,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let attr = QuiescenceAttribution::default();

    let poll_step_for = |q: u64| {
        crate::reconciler::prod_quiescence_poll_secs(q, &QuiescenceVerdict::InsufficientSamples)
    };
    assert_eq!(
        poll_step_for(1_800),
        crate::reconciler::MAX_PROD_QUIESCENCE_POLL_SECS
    );
    assert_eq!(
        crate::reconciler::prod_quiescence_poll_secs(
            1_800,
            &QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 600,
            },
        ),
        crate::reconciler::MAX_PROD_QUIESCENCE_POLL_SECS
    );
    assert_eq!(
        crate::reconciler::prod_quiescence_poll_secs(
            1_800,
            &QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 1_700,
            },
        ),
        100
    );
    let scenarios: &[(usize, usize, u64, u64, u64, &str)] = &[
        (4, 5, 120, poll_step_for(120), 10, "cap4-q120-poll"),
        (4, 5, 120, 125, 10, "cap4-q120-full-plus-jitter"),
        (4, 5, 180, poll_step_for(180), 10, "cap4-q180-poll"),
        (4, 5, 180, 190, 10, "cap4-q180-full-plus-jitter"),
        (256, 257, 180, 190, 10, "cap256-q180-full-plus-jitter"),
        (4, 5, 1_800, poll_step_for(1_800), 10, "cap4-q1800-poll"),
        (
            4,
            5,
            1_800,
            poll_step_for(1_800) + 30,
            10,
            "cap4-q1800-poll-plus-jitter",
        ),
        (
            256,
            257,
            1_800,
            poll_step_for(1_800) + 30,
            10,
            "cap256-q1800-poll-plus-jitter",
        ),
        (1, 2, 1_800, poll_step_for(1_800), 10, "cap1-2x-q1800-exact"),
        (1, 2, 3_600, poll_step_for(3_600), 16, "cap1-2x-q3600-exact"),
        (
            4,
            8,
            1_800,
            poll_step_for(1_800) + 30,
            12,
            "cap4-2x-q1800-jitter",
        ),
        (
            4,
            8,
            3_600,
            poll_step_for(3_600) + 30,
            16,
            "cap4-2x-q3600-jitter",
        ),
    ];

    for &(cap, total_scopes, quiet_period, step_secs, max_passes, label) in scenarios {
        let now = Arc::new(AtomicU64::new(1_000));
        let state = Arc::new(Mutex::new(MockClusterState::new()));
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let port = KubeClusterPort::with_clock(
            make_client(state, rt.handle()),
            rt.handle().clone(),
            KubeClusterPortConfig {
                max_observation_scopes: cap,
                ..Default::default()
            },
            clock,
        );
        let footprints: Vec<DiscoveredFootprint> = (0..total_scopes)
            .map(|i| {
                let mut fp = DiscoveredFootprint::default();
                fp.input_gvrs.insert(cm_gvr.clone());
                fp.input_scopes.insert(
                    cm_gvr.clone(),
                    ResourceScope::from_namespace(Some(&format!("{label}-{i}"))),
                );
                fp
            })
            .collect();

        let mut reached_quiescent = vec![false; total_scopes];
        for pass in 0..max_passes {
            now.store(1_000 + pass * step_secs, Ordering::SeqCst);
            for (idx, fp) in footprints.iter().enumerate() {
                let frames = port
                    .observation_frames_with_quiet_period(
                        "apps",
                        &target_ref(),
                        fp,
                        None,
                        quiet_period,
                    )
                    .expect("long quiet frames");
                if let QuiescenceVerdict::Quiescent { quiet_secs } =
                    evaluate_quiescence_with_attribution(&frames, quiet_period, 3, &attr, None)
                {
                    assert!(
                        quiet_secs >= quiet_period,
                        "{label}: scope {idx} settled early with quiet_secs={quiet_secs}"
                    );
                    reached_quiescent[idx] = true;
                }
                let guard = port.observation_history.lock().expect("lock");
                assert!(
                    guard.len() <= cap,
                    "{label}: resident cache exceeded cap={cap}"
                );
                assert!(
                    guard.waiting.len() <= cap,
                    "{label}: waiting map exceeded cap={cap}"
                );
            }
            if reached_quiescent.iter().all(|&ok| ok) {
                break;
            }
        }
        for (idx, &ok) in reached_quiescent.iter().enumerate() {
            assert!(ok, "{label}: scope {idx} failed to reach Quiescent");
        }
    }
}

#[test]
fn reconcile_hot_loop_detected_at_actual_requeue_cadence_with_scan_latency() {
    use crate::reconciler::ReconcileOutcome;
    use cupeler_sandbox::backend::InMemorySandboxBackend;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");

    for scan_latency_secs in [2u64, 5u64] {
        // 1. Hot-looping target driven by actual RequeueAfterSecs(delay) + scan latency must
        // reach Oscillating (SingleControllerHotLoop).
        let state = Arc::new(Mutex::new(MockClusterState::new()));
        {
            let mut st = state.lock().expect("lock");
            seed_demo_deployment(&mut st);
            seed_demo_rbac(&mut st);
            let spec: CupelSpec = serde_json::from_value(json!({
                "targetRef": target_ref(),
                "mode": AssayMode::Audit,
                "prodQuietPeriodSeconds": 30,
                "oracleQuietPeriodSeconds": 10,
                "maxSettleTimeoutSeconds": 180,
                "discovery": { "fieldManagers": ["demo-op"] }
            }))
            .expect("spec");
            let mut cupel = Cupel::new("demo", spec);
            cupel.metadata = ObjectMeta {
                name: Some("demo".into()),
                namespace: Some("apps".into()),
                uid: Some("cupel-uid-1".into()),
                generation: Some(1),
                resource_version: Some("1".into()),
                finalizers: Some(vec!["cupeler.org/finalizer".into()]),
                ..Default::default()
            };
            st.cupels.insert(
                ("apps".into(), "demo".into()),
                serde_json::to_value(&cupel).expect("cupel json"),
            );
        }
        let now = Arc::new(AtomicU64::new(1_000));
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let mut port = KubeClusterPort::with_clock(
            make_client(Arc::clone(&state), rt.handle()),
            rt.handle().clone(),
            KubeClusterPortConfig::default(),
            clock,
        );
        let mut sandboxes = InMemorySandboxBackend::default();
        let mut saw_oscillating = false;
        for step in 0..6u64 {
            state.lock().expect("lock").services.insert(
                ("apps".into(), "svc-hot".into()),
                json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": "svc-hot",
                        "namespace": "apps",
                        "uid": "svc-hot-uid",
                        "generation": 1,
                        "resourceVersion": (step + 1).to_string(),
                        "managedFields": [{"manager": "demo-op", "operation": "Update"}]
                    },
                    "spec": {"type": "ClusterIP", "ports": [{"port": 80}]}
                }),
            );
            let out =
                reconcile_cupel("apps", "demo", &mut port, &mut sandboxes).expect("reconcile");
            let phase = state.lock().expect("lock").cupels[&("apps".into(), "demo".into())]
                ["status"]["phase"]
                .as_str()
                .map(str::to_string);
            if phase.as_deref() == Some("Oscillating") {
                saw_oscillating = true;
                break;
            }
            match out {
                ReconcileOutcome::RequeueAfterSecs(delay) => {
                    assert!(
                        delay < 30,
                        "latency={scan_latency_secs}: expected poll delay < 30s, got {delay}s"
                    );
                    now.fetch_add(delay + scan_latency_secs, Ordering::SeqCst);
                }
                other => panic!("latency={scan_latency_secs}: unexpected outcome {other:?}"),
            }
        }
        assert!(
            saw_oscillating,
            "latency={scan_latency_secs}: hot loop was not detected at actual requeue cadence"
        );

        // 2. Quiet target must still require the full 30s quiet window before leaving
        // WaitingProdQuiescent (must not exit after the first 15s poll!).
        let q_state = Arc::new(Mutex::new(MockClusterState::new()));
        {
            let mut st = q_state.lock().expect("lock");
            seed_demo_deployment(&mut st);
            seed_demo_rbac(&mut st);
            st.services.insert(
                ("apps".into(), "svc-quiet".into()),
                json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": "svc-quiet",
                        "namespace": "apps",
                        "uid": "svc-quiet-uid",
                        "generation": 1,
                        "resourceVersion": "1",
                        "managedFields": [{"manager": "demo-op", "operation": "Update"}]
                    },
                    "spec": {"type": "ClusterIP", "ports": [{"port": 80}]}
                }),
            );
            let spec: CupelSpec = serde_json::from_value(json!({
                "targetRef": target_ref(),
                "mode": AssayMode::Audit,
                "prodQuietPeriodSeconds": 30,
                "oracleQuietPeriodSeconds": 10,
                "maxSettleTimeoutSeconds": 180,
                "discovery": { "fieldManagers": ["demo-op"] }
            }))
            .expect("spec");
            let mut cupel = Cupel::new("demo", spec);
            cupel.metadata = ObjectMeta {
                name: Some("demo".into()),
                namespace: Some("apps".into()),
                uid: Some("cupel-uid-1".into()),
                generation: Some(1),
                resource_version: Some("1".into()),
                finalizers: Some(vec!["cupeler.org/finalizer".into()]),
                ..Default::default()
            };
            st.cupels.insert(
                ("apps".into(), "demo".into()),
                serde_json::to_value(&cupel).expect("cupel json"),
            );
        }
        let q_now = Arc::new(AtomicU64::new(2_000));
        let q_clock: ClockFn = {
            let q_now = Arc::clone(&q_now);
            Arc::new(move || q_now.load(Ordering::SeqCst))
        };
        let mut q_port = KubeClusterPort::with_clock(
            make_client(Arc::clone(&q_state), rt.handle()),
            rt.handle().clone(),
            KubeClusterPortConfig::default(),
            q_clock,
        );
        let mut q_sandboxes = InMemorySandboxBackend::default();

        // t=2000: InsufficientSamples -> requeue 15s
        let out1 =
            reconcile_cupel("apps", "demo", &mut q_port, &mut q_sandboxes).expect("quiet step 1");
        assert_eq!(out1, ReconcileOutcome::RequeueAfterSecs(15));
        assert_eq!(
            q_state.lock().expect("lock").cupels[&("apps".into(), "demo".into())]["status"]["phase"],
            json!("WaitingProdQuiescent")
        );

        // t=2015: elapsed 15s < 30s -> still WaitingProdQuiescent, requeue 15s
        q_now.store(2_015, Ordering::SeqCst);
        let out2 =
            reconcile_cupel("apps", "demo", &mut q_port, &mut q_sandboxes).expect("quiet step 2");
        assert_eq!(out2, ReconcileOutcome::RequeueAfterSecs(15));
        assert_eq!(
            q_state.lock().expect("lock").cupels[&("apps".into(), "demo".into())]["status"]["phase"],
            json!("WaitingProdQuiescent")
        );

        // t=2030: full 30s quiet window elapsed -> exits WaitingProdQuiescent
        q_now.store(2_030, Ordering::SeqCst);
        let _out3 =
            reconcile_cupel("apps", "demo", &mut q_port, &mut q_sandboxes).expect("quiet step 3");
        assert_ne!(
            q_state.lock().expect("lock").cupels[&("apps".into(), "demo".into())]["status"]["phase"],
            json!("WaitingProdQuiescent")
        );
    }
}

#[test]
fn crd_defaulting_matches_kubernetes_defaulting_semantics() {
    // (a) status.properties.phase has default: "Default" WITHOUT default on status itself ->
    // extract_crd_status_default must return None, and strip_object_status must still strip
    // status: {"phase": "Default"} (not treat it as a clean server-defaulted status).
    let crd_no_status_default = json!({
        "spec": {
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "status": {
                                "type": "object",
                                "properties": {
                                    "phase": {"type": "string", "default": "Default"}
                                }
                            }
                        }
                    }
                }
            }]
        }
    });
    assert_eq!(
        super::discovery::extract_crd_status_default(&crd_no_status_default, "v1"),
        Some(("v1".into(), None))
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["metadata"]["uid"] = json!("uid-dep-1");
        dep["metadata"]["generation"] = json!(2);
        dep["spec"]["replicas"] = json!(0);
        dep["status"] = json!({"observedGeneration": 2, "replicas": 0});
        dep["metadata"]["annotations"] = json!({
            FENCED_BY_ANNOTATION: "apps/demo",
            crate::port::PRE_FENCE_REPLICAS_ANNOTATION: "1",
            "cupeler.org/paused": "true",
            FENCE_PLAN_ANNOTATION: r#"{"assayId":"assay-1","actions":[],"scrubCompleted":false,"generation":1,"fencedAtSecs":1000,"targetUid":"uid-dep-1","targetGeneration":2}"#,
        });
        let mut crd_full = crd_no_status_default.clone();
        crd_full["apiVersion"] = json!("apiextensions.k8s.io/v1");
        crd_full["kind"] = json!("CustomResourceDefinition");
        crd_full["metadata"] = json!({"name": "widgets.example.org"});
        crd_full["spec"]["group"] = json!("example.org");
        crd_full["spec"]["names"] =
            json!({"kind": "Widget", "plural": "widgets", "singular": "widget"});
        crd_full["spec"]["scope"] = json!("Namespaced");
        st.crds.insert("widgets.example.org".into(), crd_full);
        st.group_resources.insert(
            "/apis/example.org/v1".into(),
            (
                StatusCode::OK,
                json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "example.org/v1",
                    "resources": [
                        {"name": "widgets", "namespaced": true, "kind": "Widget", "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
                        {"name": "widgets/status", "namespaced": true, "kind": "Widget", "verbs": ["get", "update", "patch"]}
                    ]
                }),
            ),
        );
        st.widgets.insert(
            ("apps".into(), "w-strip".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w-strip", "namespace": "apps", "uid": "w-strip-uid", "resourceVersion": "5"},
                "spec": {"size": 1},
                "status": {"phase": "Default"}
            }),
        );
    }
    let now = Arc::new(AtomicU64::new(1_010));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let mut port = KubeClusterPort::with_clock(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
        clock,
    );
    let guard = ScrubTargetGuard {
        expected: TargetExpectedRevision::new("uid-dep-1", 2),
        fenced_by: "apps/demo".into(),
        assay_id: Some("assay-1".into()),
    };
    let gvr = GvrSelector::new("example.org", "v1", "widgets");
    let rule = StatusStripRule::whole_status(gvr.clone());
    let key = ObjectKey::namespaced(gvr.clone(), "apps", "w-strip");
    let pre = ObjectPreconditions {
        uid: Some("w-strip-uid".into()),
        resource_version: Some("5".into()),
    };
    port.strip_object_status(
        "apps",
        &target_ref(),
        &guard,
        &key,
        std::slice::from_ref(&rule),
        &pre,
    )
    .expect("strip status must execute when status itself lacks default");
    assert!(
        state
            .lock()
            .expect("lock")
            .requests
            .iter()
            .any(|r| r.method == "PUT" && r.path.ends_with("/w-strip/status")),
        "PUT /status must fire when enclosing status schema has no default"
    );

    // (b) status.default: {}, phase.default: "Pending", nested optional details (no details.default,
    // details.properties.reason.default: "Init") -> materializes {"phase": "Pending"} WITHOUT
    // synthesizing `details`, while also testing nullable/additionalProperties/array item defaults.
    let crd_nested_optional = json!({
        "spec": {
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "status": {
                                "type": "object",
                                "default": {},
                                "properties": {
                                    "phase": {"type": "string", "default": "Pending"},
                                    "details": {
                                        "type": "object",
                                        "properties": {
                                            "reason": {"type": "string", "default": "Init"}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }]
        }
    });
    assert_eq!(
        super::discovery::extract_crd_status_default(&crd_nested_optional, "v1"),
        Some(("v1".into(), Some(json!({"phase": "Pending"}))))
    );

    let crd_rich_defaults = json!({
        "spec": {
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "status": {
                                "type": "object",
                                "default": {
                                    "note": null,
                                    "optNote": null,
                                    "items": [{}],
                                    "extraMap": {"k": {}}
                                },
                                "properties": {
                                    "note": {"type": "string", "default": "auto"},
                                    "optNote": {"type": "string", "nullable": true, "default": "ignored"},
                                    "items": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "kind": {"type": "string", "default": "leaf"}
                                            }
                                        }
                                    },
                                    "extraMap": {
                                        "type": "object",
                                        "additionalProperties": {
                                            "type": "object",
                                            "properties": {
                                                "enabled": {"type": "boolean", "default": true}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }]
        }
    });
    assert_eq!(
        super::discovery::extract_crd_status_default(&crd_rich_defaults, "v1"),
        Some((
            "v1".into(),
            Some(json!({
                "note": "auto",
                "optNote": null,
                "items": [{"kind": "leaf"}],
                "extraMap": {"k": {"enabled": true}}
            }))
        ))
    );

    // Confirm post-write/replay matches {"phase": "Pending"} cleanly without synthesizing `details`.
    {
        let mut st = state.lock().expect("lock");
        let mut crd_full = crd_nested_optional.clone();
        crd_full["apiVersion"] = json!("apiextensions.k8s.io/v1");
        crd_full["kind"] = json!("CustomResourceDefinition");
        crd_full["metadata"] = json!({"name": "widgets.example.org"});
        crd_full["spec"]["group"] = json!("example.org");
        crd_full["spec"]["names"] =
            json!({"kind": "Widget", "plural": "widgets", "singular": "widget"});
        crd_full["spec"]["scope"] = json!("Namespaced");
        st.crds.insert("widgets.example.org".into(), crd_full);
        st.widgets.insert(
            ("apps".into(), "w-pending".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "w-pending", "namespace": "apps", "uid": "w-pending-uid", "resourceVersion": "9"},
                "spec": {"size": 1},
                "status": {"phase": "Pending"}
            }),
        );
        st.requests.clear();
    }
    port.invalidate_resource_meta(&gvr);
    let pending_key = ObjectKey::namespaced(gvr, "apps", "w-pending");
    let stale_pre = ObjectPreconditions {
        uid: Some("w-pending-uid".into()),
        resource_version: Some("1".into()),
    };
    port.strip_object_status(
        "apps",
        &target_ref(),
        &guard,
        &pending_key,
        std::slice::from_ref(&rule),
        &stale_pre,
    )
    .expect("replay against {\"phase\":\"Pending\"} default must no-op cleanly");
    assert!(
        state
            .lock()
            .expect("lock")
            .requests
            .iter()
            .all(|r| r.method != "PUT" && r.method != "PATCH"),
        "clean match against materialized default must skip PUT/PATCH"
    );
}

#[test]
fn observation_scope_protect_and_stale_windows_are_clamped() {
    let huge_quiet = 10_000_000;
    let protect = super::protect_secs_for_quiet_period(huge_quiet);
    let stale = super::stale_secs_for_protect(protect);
    assert_eq!(protect, 900);
    assert_eq!(stale, 1_800);

    let key = |s: &str| ("apps".into(), "op".into(), s.into());
    let mut cache = super::ObservationHistoryCache::default();
    let cap = 2;

    // Admit a 1-sample resident and a waiting contender with huge protect_secs.
    let e1 = cache
        .get_or_admit_with_protect(key("slow-1"), 1_000, cap, huge_quiet, huge_quiet)
        .expect("slow-1 admitted");
    e1.sample_count = 1;
    let e2 = cache
        .get_or_admit_with_protect(key("slow-2"), 1_000, cap, huge_quiet, huge_quiet)
        .expect("slow-2 admitted");
    e2.sample_count = 1;
    // Third scope enters waiting with huge_quiet (clamped to 900s).
    assert!(
        cache
            .get_or_admit_with_protect(key("waiter"), 1_000, cap, huge_quiet, huge_quiet)
            .is_none()
    );
    assert_eq!(cache.waiting.len(), 1);

    // At t = 1899 (899s elapsed), neither resident nor waiter has expired yet.
    assert!(
        cache
            .get_or_admit_with_protect(key("probe-before"), 1_899, cap, 120, 60)
            .is_none()
    );
    assert!(cache.waiting.contains_key(&key("waiter")));

    // At t = 1900 (900s elapsed), both the 1-sample resident and the waiter expire so
    // a normal scope can claim the slot without being permanently pinned.
    assert!(
        cache
            .get_or_admit_with_protect(key("normal"), 1_900, cap, 120, 60)
            .is_some(),
        "1-sample resident must expire at clamped 900s bound"
    );
    assert!(
        !cache.waiting.contains_key(&key("waiter")),
        "waiting entry must expire at clamped 900s bound"
    );
}

#[test]
fn discovery_refreshes_crd_status_defaults_and_keys_unversioned_v1beta1_crd() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        st.crds.insert(
            "gadgets.legacy.org".into(),
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "gadgets.legacy.org"},
                "spec": {
                    "group": "legacy.org",
                    "names": {"kind": "Gadget", "plural": "gadgets", "singular": "gadget"},
                    "scope": "Namespaced",
                    "versions": [{
                        "name": "v1beta1",
                        "served": true,
                        "storage": true,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "properties": {
                                    "status": {
                                        "type": "object",
                                        "default": {},
                                        "properties": {
                                            "phase": {"type": "string", "default": "OldDefault"}
                                        }
                                    }
                                }
                            }
                        }
                    }]
                }
            }),
        );
    }
    let port = KubeClusterPort::new(
        make_client(Arc::clone(&state), rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );
    let unversioned_gvr = GvrSelector::new("legacy.org", "", "gadgets");
    let v1beta1_key = ("legacy.org".into(), "v1beta1".into(), "gadgets".into());
    let wrong_v1_key = ("legacy.org".into(), "v1".into(), "gadgets".into());

    // Initial lookup with empty version resolves from CRD spec.versions[*].name ("v1beta1").
    let first = rt
        .block_on(port.crd_whole_status_default(&unversioned_gvr))
        .expect("fetch v1beta1 default");
    assert_eq!(first, Some(json!({"phase": "OldDefault"})));
    {
        let guard = port.crd_status_defaults.lock().expect("lock");
        assert!(
            guard.contains_key(&v1beta1_key),
            "unversioned v1beta1 CRD must cache under v1beta1"
        );
        assert!(
            !guard.contains_key(&wrong_v1_key),
            "unversioned v1beta1 CRD must not be mis-keyed under v1"
        );
    }

    // Update CRD default in-place and invoke record_api_resource_list for legacy.org/v1beta1.
    // record_api_resource_list must evict crd_status_defaults so the next lookup sees NewDefault.
    {
        let mut st = state.lock().expect("lock");
        let crd = st.crds.get_mut("gadgets.legacy.org").expect("gadgets crd");
        crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]
            ["phase"]["default"] = json!("NewDefault");
    }
    let list: k8s_openapi::apimachinery::pkg::apis::meta::v1::APIResourceList =
        serde_json::from_value(json!({
            "kind": "APIResourceList",
            "apiVersion": "v1",
            "groupVersion": "legacy.org/v1beta1",
            "resources": [
                {"name": "gadgets", "namespaced": true, "kind": "Gadget", "verbs": ["get", "list"]}
            ]
        }))
        .expect("api resource list");
    port.record_api_resource_list(
        "legacy.org",
        "v1beta1",
        &list,
        &mut BTreeMap::new(),
        &mut BTreeSet::new(),
    );
    assert!(
        !port
            .crd_status_defaults
            .lock()
            .expect("lock")
            .contains_key(&v1beta1_key),
        "record_api_resource_list must evict crd_status_defaults for (group, version)"
    );
    let refreshed = rt
        .block_on(port.crd_whole_status_default(&unversioned_gvr))
        .expect("refetch refreshed default");
    assert_eq!(refreshed, Some(json!({"phase": "NewDefault"})));

    // Empty-version invalidate_resource_meta must also evict the v1beta1 cache entry.
    port.invalidate_resource_meta(&unversioned_gvr);
    assert!(
        !port
            .crd_status_defaults
            .lock()
            .expect("lock")
            .contains_key(&v1beta1_key),
        "invalidate_resource_meta with empty version must evict v1beta1 cache entry"
    );
}

#[test]
fn observation_history_shared_key_preserves_protect_and_stale_windows() {
    let key = |s: &str| ("apps".into(), "op".into(), s.into());
    let cap = 1usize;
    let slow_q = 1_800u64;
    let fast_q = 30u64;
    let slow_protect = super::protect_secs_for_quiet_period(slow_q);
    let slow_stale = super::stale_secs_for_protect(slow_protect);
    let fast_protect = super::protect_secs_for_quiet_period(fast_q);
    assert_eq!(slow_protect, 900);
    assert_eq!(slow_stale, 1_800);
    assert_eq!(fast_protect, 120);

    // 1. Resident entry: faster Cupel hitting a shared key must not shrink protect_secs or stale_secs.
    let mut resident_cache = super::ObservationHistoryCache::default();
    let slow = resident_cache
        .get_or_admit_with_protect(key("shared-resident"), 1_000, cap, slow_protect, slow_q)
        .expect("admitted slow resident");
    slow.sample_count = 1;
    let hit = resident_cache
        .get_or_admit_with_protect(key("shared-resident"), 1_010, cap, fast_protect, fast_q)
        .expect("hit fast resident");
    assert_eq!(hit.protect_secs, slow_protect);
    assert_eq!(hit.stale_secs, slow_stale);
    assert_eq!(hit.required_quiet_secs, slow_q);
    assert!(
        resident_cache
            .get_or_admit_with_protect(key("evictor"), 1_130, cap, fast_protect, fast_q)
            .is_none(),
        "1-sample resident must not become evictable at fast protect_secs=120"
    );
    assert!(
        resident_cache
            .get_or_admit_with_protect(key("evictor-before"), 1_909, cap, fast_protect, fast_q)
            .is_none(),
        "1-sample resident must remain protected at elapsed=899s"
    );
    assert!(
        resident_cache
            .get_or_admit_with_protect(key("evictor-after"), 1_910, cap, fast_protect, fast_q)
            .is_some(),
        "1-sample resident must expire at slow protect_secs=900"
    );

    // 2. Waiting entry: faster Cupel hitting a shared contender must not shrink waiting.protect_secs.
    let mut waiting_cache = super::ObservationHistoryCache::default();
    let blocker = waiting_cache
        .get_or_admit_with_protect(key("blocker"), 1_000, cap, slow_protect, slow_q)
        .expect("admitted blocker");
    blocker.sample_count = 2;
    assert!(
        waiting_cache
            .get_or_admit_with_protect(key("shared-waiting"), 1_000, cap, slow_protect, slow_q)
            .is_none()
    );
    assert!(
        waiting_cache
            .get_or_admit_with_protect(key("shared-waiting"), 1_010, cap, fast_protect, fast_q)
            .is_none()
    );
    assert_eq!(
        waiting_cache
            .waiting
            .get(&key("shared-waiting"))
            .expect("shared-waiting still queued")
            .protect_secs,
        slow_protect
    );
    // At t=1130 (120s since 1010) and t=1909 (899s since 1010), waiting entry must stay alive.
    assert!(
        waiting_cache
            .get_or_admit_with_protect(key("probe-120"), 1_130, cap, fast_protect, fast_q)
            .is_none()
    );
    assert!(waiting_cache.waiting.contains_key(&key("shared-waiting")));
    assert!(
        waiting_cache
            .get_or_admit_with_protect(key("probe-899"), 1_909, cap, fast_protect, fast_q)
            .is_none()
    );
    assert!(waiting_cache.waiting.contains_key(&key("shared-waiting")));
    // At t=1910 (900s since 1010), waiting entry expires under its preserved slow protect_secs.
    assert!(
        waiting_cache
            .get_or_admit_with_protect(key("probe-900"), 1_910, cap, fast_protect, fast_q)
            .is_none()
    );
    assert!(!waiting_cache.waiting.contains_key(&key("shared-waiting")));
}

#[test]
fn observation_frames_since_ts_aligns_quiet_span_with_earliest_retained_frame() {
    use cupeler_core::quiescence::{
        QuiescenceAttribution, QuiescenceVerdict, evaluate_quiescence_with_attribution,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let now = Arc::new(AtomicU64::new(100));
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    let clock: ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let cap = 1usize;
    let quiet_period = 60u64;
    let port = KubeClusterPort::with_clock(
        make_client(state, rt.handle()),
        rt.handle().clone(),
        KubeClusterPortConfig {
            max_observation_scopes: cap,
            ..Default::default()
        },
        clock,
    );

    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let mut fp = DiscoveredFootprint::default();
    fp.input_gvrs.insert(cm_gvr.clone());
    fp.input_scopes
        .insert(cm_gvr, ResourceScope::from_namespace(Some("shared-since")));
    let attr = QuiescenceAttribution::default();

    // Shared scope records identical frames at t=100 and t=190.
    now.store(100, Ordering::SeqCst);
    let f100 = port
        .observation_frames_with_quiet_period("apps", &target_ref(), &fp, None, quiet_period)
        .expect("t=100");
    assert_eq!(f100.len(), 1);
    now.store(190, Ordering::SeqCst);
    let f190 = port
        .observation_frames_with_quiet_period("apps", &target_ref(), &fp, None, quiet_period)
        .expect("t=190");
    assert_eq!(f190.len(), 2);

    // Caller with since_ts=Some(150) polls unchanged at t=210: earliest retained frame >= 150 is
    // t=190, so observed_quiet_secs must be 20 (not 210-150=60) and the entry must not rotate.
    now.store(210, Ordering::SeqCst);
    let f210 = port
        .observation_frames_with_quiet_period("apps", &target_ref(), &fp, Some(150), quiet_period)
        .expect("t=210");
    assert_eq!(
        f210.iter().map(|f| f.timestamp_secs).collect::<Vec<_>>(),
        vec![190, 210]
    );
    assert!(
        !matches!(
            evaluate_quiescence_with_attribution(&f210, quiet_period, 3, &attr, None),
            QuiescenceVerdict::Quiescent { .. }
        ),
        "t=210 must not be quiescent yet with frames [190, 210] and q=60"
    );
    {
        let mut guard = port.observation_history.lock().expect("lock");
        let entry = guard.entries.values().next().expect("resident entry");
        assert_eq!(entry.observed_quiet_secs, 20);
        assert!(
            !entry.is_rotatable(210),
            "entry must not be prematurely rotatable at t=210"
        );
        let contender = ("apps".into(), "op".into(), "contender".into());
        assert!(
            guard
                .get_or_admit_with_protect(contender.clone(), 210, cap, 120, quiet_period)
                .is_none()
        );
        assert!(
            guard
                .get_or_admit_with_protect(contender, 210, cap, 120, quiet_period)
                .is_none(),
            "recurring contender must not rotate out entry before quiet span reaches 60s"
        );
    }

    // At t=249, observed_quiet_secs is 59 (still not quiescent).
    now.store(249, Ordering::SeqCst);
    let f249 = port
        .observation_frames_with_quiet_period("apps", &target_ref(), &fp, Some(150), quiet_period)
        .expect("t=249");
    assert!(
        !matches!(
            evaluate_quiescence_with_attribution(&f249, quiet_period, 3, &attr, None),
            QuiescenceVerdict::Quiescent { .. }
        ),
        "t=249 must not be quiescent yet with q=60"
    );
    {
        let guard = port.observation_history.lock().expect("lock");
        let entry = guard.entries.values().next().expect("resident entry");
        assert_eq!(entry.observed_quiet_secs, 59);
    }

    // At t=250, observed_quiet_secs reaches 60, matching evaluate_quiescence_with_attribution.
    now.store(250, Ordering::SeqCst);
    let f250 = port
        .observation_frames_with_quiet_period("apps", &target_ref(), &fp, Some(150), quiet_period)
        .expect("t=250");
    assert_eq!(
        evaluate_quiescence_with_attribution(&f250, quiet_period, 3, &attr, None),
        QuiescenceVerdict::Quiescent { quiet_secs: 60 }
    );
    {
        let guard = port.observation_history.lock().expect("lock");
        let entry = guard.entries.values().next().expect("resident entry");
        assert_eq!(entry.observed_quiet_secs, 60);
        assert!(entry.is_rotatable(250));
    }
}

#[test]
fn group_granted_sa_passes_discovery_and_remediates_without_impersonate_group_headers() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let state = Arc::new(Mutex::new(MockClusterState::new()));
    {
        let mut st = state.lock().expect("lock");
        seed_demo_deployment(&mut st);
        let dep = st
            .deployments
            .get_mut(&("apps".into(), "demo-op".into()))
            .expect("dep");
        dep["spec"]["template"]["spec"]["serviceAccountName"] = json!("group-sa");
        dep["spec"]["replicas"] = json!(0);
        dep["metadata"]["annotations"] = json!({
            FENCED_BY_ANNOTATION: "apps/demo",
            FENCE_PLAN_ANNOTATION: r#"{"assayId":"assay-grp","actions":[],"scrubCompleted":false,"targetUid":"uid-dep-1","targetGeneration":2}"#,
        });

        st.cluster_roles.insert(
            "ns-sa-group-cr".into(),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": "ns-sa-group-cr"},
                "rules": [
                    {"apiGroups": [""], "resources": ["services"], "verbs": ["get", "list", "watch", "delete"]},
                    {"apiGroups": ["example.org"], "resources": ["widgets"], "verbs": ["get", "list", "watch"]},
                    {"apiGroups": ["example.org"], "resources": ["widgets/status"], "verbs": ["get", "update", "patch"]}
                ]
            }),
        );
        // Permissions granted strictly via Group `system:serviceaccounts:apps` (no direct SA subject).
        st.cluster_role_bindings.insert(
            "ns-sa-group-crb".into(),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": {"name": "ns-sa-group-crb"},
                "subjects": [{"kind": "Group", "name": "system:serviceaccounts:apps"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "ns-sa-group-cr"}
            }),
        );
        st.crds.insert(
            "widgets.example.org".into(),
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "widgets.example.org"},
                "spec": {
                    "group": "example.org",
                    "names": {"kind": "Widget", "plural": "widgets", "singular": "widget"},
                    "scope": "Namespaced",
                    "versions": [{"name": "v1", "served": true, "storage": true}]
                }
            }),
        );
        st.services.insert(
            ("apps".into(), "group-svc".into()),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "group-svc", "namespace": "apps", "uid": "gsvc-1", "resourceVersion": "5"}
            }),
        );
        st.widgets.insert(
            ("apps".into(), "gw1".into()),
            json!({
                "apiVersion": "example.org/v1",
                "kind": "Widget",
                "metadata": {"name": "gw1", "namespace": "apps", "uid": "gw1-uid", "resourceVersion": "6"},
                "status": {"phase": "Stale"}
            }),
        );
    }

    let port_client = make_client(Arc::clone(&state), rt.handle());
    let mut port = KubeClusterPort::new(
        port_client,
        rt.handle().clone(),
        KubeClusterPortConfig::default(),
    );

    // 1. Discovery sees permissions granted via `Group: system:serviceaccounts:apps`.
    let info = port
        .inspect_target("apps", &target_ref())
        .expect("inspect target");
    assert_eq!(info.service_account, "group-sa");
    assert!(
        info.rbac_rules.iter().any(|r| {
            r.resources.iter().any(|res| res == "services") && r.verbs.iter().any(|v| v == "delete")
        }),
        "expected delete permission inherited via system:serviceaccounts:apps"
    );
    assert!(
        info.rbac_rules.iter().any(|r| {
            r.resources.iter().any(|res| res == "widgets/status")
                && r.verbs.iter().any(|v| v == "update")
        }),
        "expected widgets/status update permission inherited via system:serviceaccounts:apps"
    );

    // 2. Remediation executes delete + status strip sending ONLY Impersonate-User.
    let guard = ScrubTargetGuard {
        expected: TargetExpectedRevision::new("uid-dep-1", 2),
        fenced_by: "apps/demo".into(),
        assay_id: Some("assay-grp".into()),
    };
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "group-svc");
    port.delete_object(
        "apps",
        &target_ref(),
        &guard,
        &svc_key,
        &ObjectPreconditions {
            uid: Some("gsvc-1".into()),
            resource_version: Some("5".into()),
        },
    )
    .expect("group-authorized delete");

    let w_key = ObjectKey::namespaced(
        GvrSelector::new("example.org", "v1", "widgets"),
        "apps",
        "gw1",
    );
    let rule = StatusStripRule::whole_status(GvrSelector::new("example.org", "v1", "widgets"));
    port.strip_object_status(
        "apps",
        &target_ref(),
        &guard,
        &w_key,
        std::slice::from_ref(&rule),
        &ObjectPreconditions {
            uid: Some("gw1-uid".into()),
            resource_version: Some("6".into()),
        },
    )
    .expect("group-authorized status strip");

    let st = state.lock().expect("lock");
    assert!(
        !st.services
            .contains_key(&("apps".into(), "group-svc".into()))
    );
    assert!(
        st.widgets[&("apps".into(), "gw1".into())]
            .get("status")
            .is_none()
    );

    let impersonated: Vec<&RecordedRequest> = st
        .requests
        .iter()
        .filter(|r| r.impersonate_user.is_some())
        .collect();
    assert!(!impersonated.is_empty(), "expected impersonated requests");
    for req in impersonated {
        assert_eq!(
            req.impersonate_user.as_deref(),
            Some("system:serviceaccount:apps:group-sa")
        );
        assert!(
            req.impersonate_groups.is_empty(),
            "request {} {} must not send Impersonate-Group headers",
            req.method,
            req.path
        );
    }
}
