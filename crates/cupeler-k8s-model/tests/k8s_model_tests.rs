#![cfg(feature = "test-harness")]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use cupeler_esr::{
    DeterministicBuildHasher, EdgeKind, EsrModel, EsrOutcome, EsrViolation, ExploreConfig,
    Inconclusive, InconclusiveReason, PeriodicWriteCheck, PeriodicWriteRule, SmallDiffBucket,
    StepOutcome, explore_model_with_context,
};
use cupeler_k8s_model::harness::JsonBodyKey;
use cupeler_k8s_model::{
    ApiFault, CapturedRequest, Clock, ClockSample, CounterDomainTable, GenerationStrategy,
    GvrSelector, InMemoryApiServer, JsonBodyProjector, KubeHarness, ListTopology, ManualClock,
    ObjectKey, RbacRequest, ReplayBodyProjector, ResourceRegistry, RvDomainTable, RvValue,
    StepReplay, StepRun, TimeRelations, TransportMode, eq_without_rv_and_managed,
};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::core::v1::{ConfigMap, Event, Secret, Service};
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use kube::CustomResource;
use kube::api::{DeleteParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::Action;
use kube::runtime::finalizer::{Event as FinalizerEvent, finalizer};
use kube::{Api, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "cupeler.org",
    version = "v1alpha1",
    kind = "Cupel",
    namespaced,
    status = "CupelStatus"
)]
struct CupelSpec {
    #[serde(rename = "targetRef")]
    target_ref: TargetRef,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
struct TargetRef {
    name: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
struct CupelStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phase: Option<String>,
}

const REPLICAS_HANDOFF_FIELD_MANAGER: &str = "minkgw-replicas-handoff";

fn widget_gvr() -> GvrSelector {
    GvrSelector::new("example.io", "v1", "widgets")
}

fn cupel_gvr() -> GvrSelector {
    GvrSelector::new("cupeler.org", "v1alpha1", "cupels")
}

fn deploy_gvr() -> GvrSelector {
    GvrSelector::new("apps", "v1", "deployments")
}

fn svc_gvr() -> GvrSelector {
    GvrSelector::core("v1", "services")
}

fn cm_gvr() -> GvrSelector {
    GvrSelector::core("v1", "configmaps")
}

fn secret_gvr() -> GvrSelector {
    GvrSelector::core("v1", "secrets")
}

fn event_gvr() -> GvrSelector {
    GvrSelector::core("v1", "events")
}

fn pdb_gvr() -> GvrSelector {
    GvrSelector::new("policy", "v1", "poddisruptionbudgets")
}

fn hpa_gvr() -> GvrSelector {
    GvrSelector::new("autoscaling", "v2", "horizontalpodautoscalers")
}

fn registry_with_crds() -> ResourceRegistry {
    let mut reg = ResourceRegistry::with_default_builtins();
    let mut widget_lists = BTreeMap::new();
    widget_lists.insert("/spec/atomicItems".into(), ListTopology::Atomic);
    widget_lists.insert("/spec/setTags".into(), ListTopology::Set);
    widget_lists.insert(
        "/spec/mapEntries".into(),
        ListTopology::MapByKeys(vec!["name".into()]),
    );
    reg.register_crd(widget_gvr(), "Widget", true, true, widget_lists);
    reg.register_crd(cupel_gvr(), "Cupel", true, true, BTreeMap::new());
    reg
}

fn req(
    method: &str,
    uri: &str,
    content_type: Option<&str>,
    body: Option<&Value>,
) -> CapturedRequest {
    let mut headers = Vec::new();
    if let Some(ct) = content_type {
        headers.push(("content-type".into(), ct.into()));
    }
    let body = body
        .map(|v| serde_json::to_vec(v).expect("serialize request body"))
        .unwrap_or_default();
    CapturedRequest {
        method: method.into(),
        uri: uri.into(),
        headers,
        body,
    }
}

fn parse_body(resp_body: &[u8]) -> Value {
    serde_json::from_slice(resp_body).expect("parse JSON response body")
}

fn ssa_req(uri: &str, body: &Value) -> CapturedRequest {
    req(
        "PATCH",
        uri,
        Some("application/apply-patch+yaml"),
        Some(body),
    )
}

fn merge_req(uri: &str, body: &Value) -> CapturedRequest {
    req(
        "PATCH",
        uri,
        Some("application/merge-patch+json"),
        Some(body),
    )
}

fn json_patch_req(uri: &str, ops: &Value) -> CapturedRequest {
    req("PATCH", uri, Some("application/json-patch+json"), Some(ops))
}

/// Minimal dependency-free two-future join combinator (no `futures` crate or
/// `tokio/macros` required).
struct Join2<A, B> {
    a: Pin<Box<A>>,
    b: Pin<Box<B>>,
    a_out: Option<bool>,
    b_out: Option<bool>,
}

impl<A, B> Join2<A, B> {
    fn new(a: A, b: B) -> Self {
        Self {
            a: Box::pin(a),
            b: Box::pin(b),
            a_out: None,
            b_out: None,
        }
    }
}

impl<A, B, OA, OB> Future for Join2<A, B>
where
    A: Future<Output = OA>,
    B: Future<Output = OB>,
{
    type Output = (bool, bool);

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.a_out.is_none()
            && let Poll::Ready(_) = self.a.as_mut().poll(cx)
        {
            self.a_out = Some(true);
        }
        if self.b_out.is_none()
            && let Poll::Ready(_) = self.b.as_mut().poll(cx)
        {
            self.b_out = Some(true);
        }
        match (self.a_out, self.b_out) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            _ => Poll::Pending,
        }
    }
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    use std::hash::BuildHasher;
    DeterministicBuildHasher.hash_one(value)
}

fn assert_eq_and_hash<T: Eq + Hash>(a: &T, b: &T) {
    assert!(a == b);
    assert_eq!(hash_of(a), hash_of(b));
}

fn sample_cupel(ns: &str, name: &str) -> Cupel {
    serde_json::from_value(json!({
        "apiVersion": "cupeler.org/v1alpha1",
        "kind": "Cupel",
        "metadata": {
            "name": name,
            "namespace": ns
        },
        "spec": {
            "targetRef": {
                "name": "target-ctrl"
            }
        }
    }))
    .expect("construct Cupel")
}

// ---------------------------------------------------------------------------
// 1. REST basics, conflicts, selectors, pagination, RBAC, and GC
// ---------------------------------------------------------------------------

#[test]
fn rest_basics_conflicts_selectors_pagination_rbac_and_gc() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let mut clock = ManualClock::new(1_700_000_000);

    // Bad URI, missing metadata.name, unsupported method, unknown subresource.
    assert_eq!(
        server
            .handle_http(&req("GET", "/not-k8s", None, None), &clock)
            .status,
        400
    );
    assert_eq!(
        server
            .handle_http(
                &req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps",
                    None,
                    Some(&json!({}))
                ),
                &clock
            )
            .status,
        422
    );
    assert_eq!(
        server
            .handle_http(
                &req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps/cm-a",
                    None,
                    Some(&json!({}))
                ),
                &clock
            )
            .status,
        405
    );
    assert_eq!(
        server
            .handle_http(
                &req(
                    "GET",
                    "/api/v1/namespaces/default/configmaps/cm-a/bogus",
                    None,
                    None
                ),
                &clock
            )
            .status,
        404
    );

    // POST create + 409 AlreadyExists + GET + 404.
    let cm_a = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "cm-a",
            "labels": {"env": "prod", "tier": "web", "role": "primary"}
        },
        "data": {"k": "v1"}
    });
    let created = server.handle_http(
        &req(
            "POST",
            "https://mock.local/api/v1/namespaces/default/configmaps",
            Some("application/json"),
            Some(&cm_a),
        ),
        &clock,
    );
    assert_eq!(created.status, 201);
    let created_val = parse_body(&created.body);
    let rv1 = created_val["metadata"]["resourceVersion"]
        .as_str()
        .expect("rv")
        .to_string();
    let uid1 = created_val["metadata"]["uid"]
        .as_str()
        .expect("uid")
        .to_string();
    assert_eq!(server.current_rv(), rv1.parse::<u64>().expect("numeric rv"));

    let dup = server.handle_http(
        &req(
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some("application/json"),
            Some(&cm_a),
        ),
        &clock,
    );
    assert_eq!(dup.status, 409);

    let got = server.handle_http(
        &req(
            "GET",
            "/api/v1/namespaces/default/configmaps/cm-a",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(got.status, 200);
    assert_eq!(parse_body(&got.body)["data"]["k"], json!("v1"));
    assert_eq!(
        server
            .handle_http(
                &req(
                    "GET",
                    "/api/v1/namespaces/default/configmaps/missing",
                    None,
                    None
                ),
                &clock
            )
            .status,
        404
    );

    // PUT replace: RV conflict (409) then matching RV (200).
    let stale_put = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "cm-a", "resourceVersion": "9999"},
        "data": {"k": "stale"}
    });
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/api/v1/namespaces/default/configmaps/cm-a",
                    Some("application/json"),
                    Some(&stale_put),
                ),
                &clock,
            )
            .status,
        409
    );
    let ok_put = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "cm-a", "resourceVersion": rv1},
        "data": {"k": "v2"}
    });
    let put_resp = server.handle_http(
        &req(
            "PUT",
            "/api/v1/namespaces/default/configmaps/cm-a",
            Some("application/json"),
            Some(&ok_put),
        ),
        &clock,
    );
    assert_eq!(put_resp.status, 200);
    let rv2 = parse_body(&put_resp.body)["metadata"]["resourceVersion"]
        .as_str()
        .expect("rv2")
        .to_string();
    assert_ne!(rv1, rv2);

    // DELETE preconditions: UID conflict & RV conflict -> 409, matching -> 200.
    let bad_uid_del = req(
        "DELETE",
        "/api/v1/namespaces/default/configmaps/cm-a",
        Some("application/json"),
        Some(&json!({"preconditions": {"uid": "wrong-uid"}})),
    );
    assert_eq!(server.handle_http(&bad_uid_del, &clock).status, 409);

    let bad_rv_del = req(
        "DELETE",
        "/api/v1/namespaces/default/configmaps/cm-a?resourceVersion=1",
        None,
        None,
    );
    assert_eq!(server.handle_http(&bad_rv_del, &clock).status, 409);

    // Seed several ConfigMaps across namespaces for LIST selectors & pagination.
    for (ns, name, env, tier, extra) in [
        ("default", "cm-b", "prod", "api", Some("extra")),
        ("default", "cm-c", "prod", "web", None),
        ("default", "cm-d", "staging", "web", None),
        ("other", "cm-e", "prod", "web", None),
    ] {
        let mut labels = json!({"env": env, "tier": tier});
        if let Some(ex) = extra {
            labels["extra"] = json!(ex);
        }
        server.seed_object(
            ObjectKey::namespaced(cm_gvr(), ns, name),
            json!({"metadata": {"labels": labels}}),
        );
    }

    // Complex labelSelector: ==, !=, in, notin, exists, !exists.
    let list_sel = server.handle_http(
        &req(
            "GET",
            "/api/v1/namespaces/default/configmaps?labelSelector=env%3D%3Dprod%2Ctier+in+(web%2Capi)%2C!extra",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(list_sel.status, 200);
    let sel_items = parse_body(&list_sel.body)["items"]
        .as_array()
        .expect("items")
        .clone();
    let sel_names: Vec<&str> = sel_items
        .iter()
        .filter_map(|i| i["metadata"]["name"].as_str())
        .collect();
    assert_eq!(sel_names, vec!["cm-c"]);

    // labelSelector != and notin.
    let list_not = server.handle_http(
        &req(
            "GET",
            "/api/v1/configmaps?labelSelector=env!=staging,tier+notin+(api)&fieldSelector=metadata.namespace=default,metadata.name!=cm-a",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(list_not.status, 200);
    let not_names: Vec<String> = parse_body(&list_not.body)["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|i| i["metadata"]["name"].as_str().map(ToOwned::to_owned))
        .collect();
    assert_eq!(not_names, vec!["cm-c"]);

    // Unsupported fieldSelector key latches a modeling gap; malformed syntax returns 400.
    assert_eq!(
        server
            .handle_http(
                &req(
                    "GET",
                    "/api/v1/configmaps?fieldSelector=spec.bad=1",
                    None,
                    None
                ),
                &clock
            )
            .status,
        500
    );
    assert!(
        server
            .take_modeling_gap()
            .is_some_and(|g| g.0.contains("fieldSelector"))
    );
    assert_eq!(
        server
            .handle_http(
                &req(
                    "GET",
                    "/api/v1/configmaps?fieldSelector=badterm",
                    None,
                    None
                ),
                &clock
            )
            .status,
        400
    );
    assert!(server.take_modeling_gap().is_none());
    assert_eq!(
        server
            .handle_http(
                &req("GET", "/api/v1/configmaps?limit=0", None, None),
                &clock
            )
            .status,
        400
    );
    assert_eq!(
        server
            .handle_http(
                &req("GET", "/api/v1/configmaps?continue=999", None, None),
                &clock
            )
            .status,
        410
    );

    // limit + continue pagination across default namespace (4 objects: cm-a..cm-d).
    let page1 = parse_body(
        &server
            .handle_http(
                &req(
                    "GET",
                    "/api/v1/namespaces/default/configmaps?limit=2",
                    None,
                    None,
                ),
                &clock,
            )
            .body,
    );
    assert_eq!(page1["items"].as_array().map(Vec::len), Some(2));
    let cont = page1["metadata"]["continue"]
        .as_str()
        .expect("continue token");
    assert!(page1["metadata"]["resourceVersion"].as_str().is_some());
    let page2 = parse_body(
        &server
            .handle_http(
                &req(
                    "GET",
                    &format!("/api/v1/namespaces/default/configmaps?limit=2&continue={cont}"),
                    None,
                    None,
                ),
                &clock,
            )
            .body,
    );
    assert_eq!(page2["items"].as_array().map(Vec::len), Some(2));
    assert!(page2["metadata"].get("continue").is_none());

    // Delete cm-a with matching UID and RV preconditions.
    let ok_del = req(
        "DELETE",
        "/api/v1/namespaces/default/configmaps/cm-a",
        Some("application/json"),
        Some(&json!({"preconditions": {"uid": uid1, "resourceVersion": rv2}})),
    );
    assert_eq!(server.handle_http(&ok_del, &clock).status, 200);
    assert!(
        server
            .get_object(&ObjectKey::namespaced(cm_gvr(), "default", "cm-a"))
            .is_none()
    );

    // RBAC impersonation callback returning 403.
    server.set_rbac_policy(Some(Arc::new(|r: &RbacRequest| {
        !(r.user == "system:serviceaccount:default:readonly" && r.verb == "delete")
    })));
    let denied = CapturedRequest {
        method: "DELETE".into(),
        uri: "/api/v1/namespaces/default/configmaps/cm-b".into(),
        headers: vec![(
            "Impersonate-User".into(),
            "system:serviceaccount:default:readonly".into(),
        )],
        body: Vec::new(),
    };
    assert_eq!(server.handle_http(&denied, &clock).status, 403);
    assert!(
        server
            .get_object(&ObjectKey::namespaced(cm_gvr(), "default", "cm-b"))
            .is_some()
    );
    server.set_rbac_policy(None);

    // gc_orphaned_objects honoring finalizers.
    let owner_key = ObjectKey::namespaced(cm_gvr(), "default", "owner");
    server.seed_object(owner_key.clone(), json!({}));
    let live_owner_uid = server.get_object(&owner_key).unwrap()["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_string();

    let kept_child = ObjectKey::namespaced(cm_gvr(), "default", "kept-child");
    server.seed_object(
        kept_child.clone(),
        json!({"metadata": {"ownerReferences": [{"uid": live_owner_uid}]}}),
    );
    let orphan_plain = ObjectKey::namespaced(cm_gvr(), "default", "orphan-plain");
    server.seed_object(
        orphan_plain.clone(),
        json!({"metadata": {"ownerReferences": [{"uid": "dead-uid"}]}}),
    );
    let orphan_fin = ObjectKey::namespaced(cm_gvr(), "default", "orphan-fin");
    server.seed_object(
        orphan_fin.clone(),
        json!({
            "metadata": {
                "generation": 2,
                "finalizers": ["example.io/cleanup"],
                "ownerReferences": [{"uid": "dead-uid"}]
            }
        }),
    );

    clock.advance_secs(10);
    server.gc_orphaned_objects(&clock);
    assert!(server.get_object(&kept_child).is_some());
    assert!(server.get_object(&orphan_plain).is_none());
    let fin_obj = server
        .get_object(&orphan_fin)
        .expect("finalized orphan stays");
    assert!(fin_obj["metadata"]["deletionTimestamp"].as_str().is_some());
    assert_eq!(fin_obj["metadata"]["generation"], json!(3));

    // Also confirm ResourceRegistry helpers on empty registry and cluster-scoped CRD.
    let mut custom_reg = ResourceRegistry::new();
    let cluster_gvr = GvrSelector::new("example.io", "v1", "clusterwidgets");
    custom_reg.register_crd(
        cluster_gvr.clone(),
        "ClusterWidget",
        false,
        false,
        BTreeMap::new(),
    );
    custom_reg.register_list_topology(&cluster_gvr, "/spec/items", ListTopology::Atomic);
    assert_eq!(
        custom_reg.list_topology(&cluster_gvr, "/spec/items"),
        Some(&ListTopology::Atomic)
    );
    assert_eq!(
        custom_reg.get(&cluster_gvr).map(|r| r.generation_strategy),
        Some(GenerationStrategy::CrdWithoutStatusSubresource)
    );
    let mut cluster_server = InMemoryApiServer::new(custom_reg);
    let cw_resp = cluster_server.handle_http(
        &req(
            "POST",
            "/apis/example.io/v1/clusterwidgets",
            Some("application/json"),
            Some(&json!({"metadata": {"name": "cw-1"}})),
        ),
        &clock,
    );
    assert_eq!(cw_resp.status, 201);
    assert!(
        parse_body(&cw_resp.body)["metadata"]
            .get("namespace")
            .is_none()
    );
    assert_eq!(cluster_server.list_objects(&cluster_gvr).len(), 1);
}

// ---------------------------------------------------------------------------
// 2. Per-resource GenerationStrategy & universal graceful deletion
// ---------------------------------------------------------------------------

#[test]
fn generation_strategy_and_universal_graceful_deletion() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);

    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "w1");
    server.seed_object(
        w_key.clone(),
        json!({
            "metadata": {
                "generation": 1,
                "finalizers": ["example.io/fin"]
            },
            "spec": {"replicas": 1},
            "status": {"observedGeneration": 1}
        }),
    );

    // Annotation patch on CrdWithStatusSubresource does NOT bump generation.
    let resp = server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/widgets/w1",
            &json!({"metadata": {"annotations": {"note": "a"}}}),
        ),
        &clock,
    );
    assert_eq!(resp.status, 200);
    assert_eq!(
        server.get_object(&w_key).unwrap()["metadata"]["generation"],
        json!(1)
    );

    // Spec change on CRD DOES bump generation.
    let resp = server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/widgets/w1",
            &json!({"spec": {"replicas": 2}}),
        ),
        &clock,
    );
    assert_eq!(resp.status, 200);
    assert_eq!(
        server.get_object(&w_key).unwrap()["metadata"]["generation"],
        json!(2)
    );
    // Sync observedGeneration == generation before deletion.
    server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/widgets/w1/status",
            &json!({"status": {"observedGeneration": 2}}),
        ),
        &clock,
    );

    // First DELETE on finalized CRD sets deletionTimestamp and bumps generation 2 -> 3.
    let del1 = server.handle_http(
        &req(
            "DELETE",
            "/apis/example.io/v1/namespaces/default/widgets/w1",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(del1.status, 200);
    let w_del = server.get_object(&w_key).unwrap();
    assert!(w_del["metadata"]["deletionTimestamp"].as_str().is_some());
    assert_eq!(w_del["metadata"]["generation"], json!(3));

    // Repeated DELETE while deletionTimestamp is already set does NOT bump generation again.
    let del2 = server.handle_http(
        &req(
            "DELETE",
            "/apis/example.io/v1/namespaces/default/widgets/w1",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(del2.status, 200);
    assert_eq!(
        server.get_object(&w_key).unwrap()["metadata"]["generation"],
        json!(3)
    );

    // Clearing finalizers immediately removes the deleting object.
    let clear_fin = server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/widgets/w1",
            &json!({"metadata": {"finalizers": []}}),
        ),
        &clock,
    );
    assert_eq!(clear_fin.status, 200);
    assert!(server.get_object(&w_key).is_none());

    // apps/v1 Deployment annotation patch DOES bump generation; repeat is a no-op.
    let d_key = ObjectKey::namespaced(deploy_gvr(), "default", "web");
    server.seed_object(
        d_key.clone(),
        json!({
            "metadata": {
                "generation": 1,
                "finalizers": ["example.io/dep-fin"]
            },
            "spec": {"replicas": 3},
            "status": {"observedGeneration": 1}
        }),
    );
    let ann_patch =
        json!({"metadata": {"annotations": {"kubectl.kubernetes.io/restartedAt": "t1"}}});
    let d1 = server.handle_http(
        &merge_req(
            "/apis/apps/v1/namespaces/default/deployments/web",
            &ann_patch,
        ),
        &clock,
    );
    assert_eq!(d1.status, 200);
    assert_eq!(
        server.get_object(&d_key).unwrap()["metadata"]["generation"],
        json!(2)
    );
    let rv_after_first = server.get_object(&d_key).unwrap()["metadata"]["resourceVersion"].clone();

    server.reset_step_ledger();
    let d2 = server.handle_http(
        &merge_req(
            "/apis/apps/v1/namespaces/default/deployments/web",
            &ann_patch,
        ),
        &clock,
    );
    assert_eq!(d2.status, 200);
    assert_eq!(
        server.get_object(&d_key).unwrap()["metadata"]["generation"],
        json!(2)
    );
    assert_eq!(
        server.get_object(&d_key).unwrap()["metadata"]["resourceVersion"],
        rv_after_first
    );
    assert!(!server.mutated_server());

    // First DELETE on finalized Deployment sets deletionTimestamp and bumps generation 2 -> 3.
    server.handle_http(
        &req(
            "DELETE",
            "/apis/apps/v1/namespaces/default/deployments/web",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(
        server.get_object(&d_key).unwrap()["metadata"]["generation"],
        json!(3)
    );
    // Repeated DELETE is a no-op.
    server.handle_http(
        &req(
            "DELETE",
            "/apis/apps/v1/namespaces/default/deployments/web",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(
        server.get_object(&d_key).unwrap()["metadata"]["generation"],
        json!(3)
    );

    // Unregistered built-in resources fail closed by latching modeling_gap.
    for uri in [
        "/apis/batch/v1/namespaces/default/jobs/j1",
        "/api/v1/namespaces/default/pods/p1",
    ] {
        let mut s = InMemoryApiServer::new(registry_with_crds());
        let resp = s.handle_http(&req("GET", uri, None, None), &clock);
        assert_eq!(resp.status, 500);
        let gap = s.take_modeling_gap().expect("modeling gap must latch");
        assert!(
            gap.0.contains("unregistered built-in resource"),
            "unexpected gap: {gap}"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Endpoint isolation: main resource, /status, and /scale
// ---------------------------------------------------------------------------

#[test]
fn endpoint_isolation_main_status_and_scale() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);

    // Main resource POST ignores .status when has_status_subresource is true.
    let create = server.handle_http(
        &req(
            "POST",
            "/apis/apps/v1/namespaces/default/deployments",
            Some("application/json"),
            Some(&json!({
                "metadata": {"name": "app"},
                "spec": {"replicas": 2},
                "status": {"replicas": 99}
            })),
        ),
        &clock,
    );
    assert_eq!(create.status, 201);
    let d_key = ObjectKey::namespaced(deploy_gvr(), "default", "app");
    assert!(server.get_object(&d_key).unwrap().get("status").is_none());

    // /status PUT writes .status and ignores non-.status fields.
    let rv1 = server.get_object(&d_key).unwrap()["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();
    let st_put = server.handle_http(
        &req(
            "PUT",
            "/apis/apps/v1/namespaces/default/deployments/app/status",
            Some("application/json"),
            Some(&json!({
                "metadata": {"name": "app", "resourceVersion": rv1},
                "spec": {"replicas": 42},
                "status": {"replicas": 2, "readyReplicas": 2}
            })),
        ),
        &clock,
    );
    assert_eq!(st_put.status, 200);
    assert_eq!(
        server.get_object(&d_key).unwrap()["spec"]["replicas"],
        json!(2)
    );
    assert_eq!(
        server.get_object(&d_key).unwrap()["status"]["replicas"],
        json!(2)
    );

    // /status checks RV CAS (409 on stale RV).
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/apps/v1/namespaces/default/deployments/app/status",
                    &json!({
                        "metadata": {"resourceVersion": "1"},
                        "status": {"readyReplicas": 0}
                    }),
                ),
                &clock,
            )
            .status,
        409
    );

    // Main resource PUT ignores .status (preserves existing .status).
    let rv2 = server.get_object(&d_key).unwrap()["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();
    let main_put = server.handle_http(
        &req(
            "PUT",
            "/apis/apps/v1/namespaces/default/deployments/app",
            Some("application/json"),
            Some(&json!({
                "metadata": {"name": "app", "resourceVersion": rv2},
                "spec": {"replicas": 4},
                "status": {"replicas": 0}
            })),
        ),
        &clock,
    );
    assert_eq!(main_put.status, 200);
    assert_eq!(
        server.get_object(&d_key).unwrap()["spec"]["replicas"],
        json!(4)
    );
    assert_eq!(
        server.get_object(&d_key).unwrap()["status"]["replicas"],
        json!(2)
    );

    // /scale GET, PUT, and PATCH (merge + json-patch).
    let scale_get = parse_body(
        &server
            .handle_http(
                &req(
                    "GET",
                    "/apis/apps/v1/namespaces/default/deployments/app/scale",
                    None,
                    None,
                ),
                &clock,
            )
            .body,
    );
    assert_eq!(scale_get["spec"]["replicas"], json!(4));
    assert_eq!(scale_get["status"]["replicas"], json!(2));

    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/apps/v1/namespaces/default/deployments/app/scale",
                    Some("application/json"),
                    Some(&json!({"metadata": {"resourceVersion": "1"}, "spec": {"replicas": 9}})),
                ),
                &clock,
            )
            .status,
        409
    );

    let scale_put = server.handle_http(
        &req(
            "PUT",
            "/apis/apps/v1/namespaces/default/deployments/app/scale",
            Some("application/json"),
            Some(&json!({"spec": {"replicas": 5}})),
        ),
        &clock,
    );
    assert_eq!(scale_put.status, 200);
    assert_eq!(parse_body(&scale_put.body)["spec"]["replicas"], json!(5));

    let scale_mp = server.handle_http(
        &merge_req(
            "/apis/apps/v1/namespaces/default/deployments/app/scale",
            &json!({"spec": {"replicas": 6}}),
        ),
        &clock,
    );
    assert_eq!(scale_mp.status, 200);
    assert_eq!(
        server.get_object(&d_key).unwrap()["spec"]["replicas"],
        json!(6)
    );

    let scale_jp = server.handle_http(
        &json_patch_req(
            "/apis/apps/v1/namespaces/default/deployments/app/scale",
            &json!([{"op": "replace", "path": "/spec/replicas", "value": 7}]),
        ),
        &clock,
    );
    assert_eq!(scale_jp.status, 200);
    assert_eq!(
        server.get_object(&d_key).unwrap()["spec"]["replicas"],
        json!(7)
    );

    assert_eq!(
        server
            .handle_http(
                &req(
                    "PATCH",
                    "/apis/apps/v1/namespaces/default/deployments/app/scale",
                    Some("application/strategic-merge-patch+json"),
                    Some(&json!({})),
                ),
                &clock,
            )
            .status,
        415
    );
}

// ---------------------------------------------------------------------------
// 4. Real kube::runtime::finalizer::finalizer + RFC 6902 test preconditions
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TestReconcileErr(String);

impl std::fmt::Display for TestReconcileErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TestReconcileErr {}

#[test]
fn real_kube_runtime_finalizer_and_json_patch_test_preconditions() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);
    let mut harness = KubeHarness::new("default");

    let c_key = ObjectKey::namespaced(cupel_gvr(), "default", "cpl-1");
    let cupel = sample_cupel("default", "cpl-1");

    // 1. Create Cupel via typed kube::Api (metadata.finalizers omitted).
    let created: Cupel = harness
        .run_atomic(&mut server, &clock, &cupel, async |client, _clk, obj| {
            let api: Api<Cupel> = Api::namespaced(client, "default");
            api.create(&PostParams::default(), obj)
                .await
                .expect("create Cupel")
        })
        .expect("run_atomic create");
    assert!(created.finalizers().is_empty());
    let initial_rv = created.resource_version().expect("initial rv");

    // 2. Direct RFC 6902 JSON-patch `test` precondition: mismatch -> 422, match -> 200.
    let bad_test = server.handle_http(
        &json_patch_req(
            "/apis/cupeler.org/v1alpha1/namespaces/default/cupels/cpl-1",
            &json!([
                {"op": "test", "path": "/metadata/resourceVersion", "value": "999"},
                {"op": "add", "path": "/metadata/labels", "value": {"a": "b"}}
            ]),
        ),
        &clock,
    );
    assert_eq!(bad_test.status, 422);

    let ok_test = server.handle_http(
        &json_patch_req(
            "/apis/cupeler.org/v1alpha1/namespaces/default/cupels/cpl-1",
            &json!([
                {"op": "test", "path": "/metadata/resourceVersion", "value": initial_rv},
                {"op": "add", "path": "/metadata/labels", "value": {"a": "b"}}
            ]),
        ),
        &clock,
    );
    assert_eq!(ok_test.status, 200);

    // 3. Also cover move, copy, remove, and /status json-patch.
    let jp_ops = server.handle_http(
        &json_patch_req(
            "/apis/cupeler.org/v1alpha1/namespaces/default/cupels/cpl-1",
            &json!([
                {"op": "copy", "from": "/metadata/labels/a", "path": "/metadata/labels/b"},
                {"op": "move", "from": "/metadata/labels/b", "path": "/metadata/labels/c"},
                {"op": "remove", "path": "/metadata/labels/c"}
            ]),
        ),
        &clock,
    );
    assert_eq!(jp_ops.status, 200);
    let jp_status = server.handle_http(
        &json_patch_req(
            "/apis/cupeler.org/v1alpha1/namespaces/default/cupels/cpl-1/status",
            &json!([{"op": "add", "path": "/status", "value": {"phase": "Pending"}}]),
        ),
        &clock,
    );
    assert_eq!(jp_status.status, 200);

    // 4. Run unmodified kube::runtime::finalizer::finalizer:
    //    (a) Add finalizer to newly created object with omitted metadata.finalizers.
    let fetched: Cupel = harness
        .run_atomic(&mut server, &clock, &(), async |client, _clk, ()| {
            let api: Api<Cupel> = Api::namespaced(client, "default");
            api.get("cpl-1").await.expect("get")
        })
        .expect("get");
    let saw_apply = harness
        .run_atomic(&mut server, &clock, &fetched, async |client, _clk, obj| {
            let api: Api<Cupel> = Api::namespaced(client, "default");
            let applied = std::sync::atomic::AtomicBool::new(false);
            let applied_ref = &applied;
            finalizer(
                &api,
                "cupeler.org/finalizer",
                Arc::new(obj.clone()),
                |ev| async move {
                    if matches!(ev, FinalizerEvent::Apply(_)) {
                        applied_ref.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    Ok::<Action, TestReconcileErr>(Action::await_change())
                },
            )
            .await
            .expect("finalizer add");
            applied.load(std::sync::atomic::Ordering::SeqCst)
        })
        .expect("run_atomic finalizer add");
    assert!(!saw_apply);
    assert_eq!(
        server.get_object(&c_key).unwrap()["metadata"]["finalizers"],
        json!(["cupeler.org/finalizer"])
    );

    //    (b) Next reconcile runs Event::Apply.
    let with_fin: Cupel = harness
        .run_atomic(&mut server, &clock, &(), async |client, _clk, ()| {
            Api::<Cupel>::namespaced(client, "default")
                .get("cpl-1")
                .await
                .expect("get with fin")
        })
        .expect("get with fin");
    let applied = harness
        .run_atomic(&mut server, &clock, &with_fin, async |client, _clk, obj| {
            let api: Api<Cupel> = Api::namespaced(client, "default");
            let ran_apply = std::sync::atomic::AtomicBool::new(false);
            let ran_apply_ref = &ran_apply;
            finalizer(
                &api,
                "cupeler.org/finalizer",
                Arc::new(obj.clone()),
                |ev| async move {
                    if matches!(ev, FinalizerEvent::Apply(_)) {
                        ran_apply_ref.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    Ok::<Action, TestReconcileErr>(Action::await_change())
                },
            )
            .await
            .expect("finalizer apply");
            ran_apply.load(std::sync::atomic::Ordering::SeqCst)
        })
        .expect("run_atomic apply");
    assert!(applied);

    //    (c) Delete sets deletionTimestamp and bumps generation.
    let gen_before_del = server.get_object(&c_key).unwrap()["metadata"]["generation"]
        .as_i64()
        .unwrap();
    harness
        .run_atomic(&mut server, &clock, &(), async |client, _clk, ()| {
            Api::<Cupel>::namespaced(client, "default")
                .delete("cpl-1", &DeleteParams::default())
                .await
                .expect("delete")
        })
        .expect("run_atomic delete");
    assert!(
        server.get_object(&c_key).unwrap()["metadata"]["deletionTimestamp"]
            .as_str()
            .is_some()
    );
    assert_eq!(
        server.get_object(&c_key).unwrap()["metadata"]["generation"],
        json!(gen_before_del + 1)
    );

    //    (d) Cleanup runs Event::Cleanup, removes finalizer via test+remove, and deletes object.
    let deleting: Cupel = harness
        .run_atomic(&mut server, &clock, &(), async |client, _clk, ()| {
            Api::<Cupel>::namespaced(client, "default")
                .get("cpl-1")
                .await
                .expect("get deleting")
        })
        .expect("get deleting");
    let cleaned = harness
        .run_atomic(&mut server, &clock, &deleting, async |client, _clk, obj| {
            let api: Api<Cupel> = Api::namespaced(client, "default");
            let ran_cleanup = std::sync::atomic::AtomicBool::new(false);
            let ran_cleanup_ref = &ran_cleanup;
            finalizer(
                &api,
                "cupeler.org/finalizer",
                Arc::new(obj.clone()),
                |ev| async move {
                    if matches!(ev, FinalizerEvent::Cleanup(_)) {
                        ran_cleanup_ref.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    Ok::<Action, TestReconcileErr>(Action::await_change())
                },
            )
            .await
            .expect("finalizer cleanup");
            ran_cleanup.load(std::sync::atomic::Ordering::SeqCst)
        })
        .expect("run_atomic cleanup");
    assert!(cleaned);
    assert!(server.get_object(&c_key).is_none());
}

// ---------------------------------------------------------------------------
// 5. Fail-closed Server-Side Apply (all 5 minkgw shapes + list topologies)
// ---------------------------------------------------------------------------

#[test]
fn ssa_minkgw_call_sites_conflicts_coownership_and_topologies() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);
    let mut harness = KubeHarness::new("default");

    // Shape 1: backend_tls_policy.rs / tls_policy.rs — Events SSA (force=true) + Secret merge-patch.
    let ev_resp = harness
        .run_atomic(&mut server, &clock, &(), async |client, _clk, ()| {
            let api: Api<Event> = Api::namespaced(client, "default");
            let ev = json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": {"name": "tls-evt", "namespace": "default"},
                "reason": "PolicyAccepted",
                "message": "accepted"
            });
            api.patch(
                "tls-evt",
                &PatchParams::apply("minkgw").force(),
                &Patch::Apply(&ev),
            )
            .await
            .expect("events SSA")
        })
        .expect("events SSA atomic");
    assert_eq!(ev_resp.metadata.name.as_deref(), Some("tls-evt"));
    assert!(
        server
            .get_object(&ObjectKey::namespaced(event_gvr(), "default", "tls-evt"))
            .is_some()
    );

    let sec_key = ObjectKey::namespaced(secret_gvr(), "default", "tls-cert");
    server.seed_object(sec_key.clone(), json!({"stringData": {"tls.crt": "old"}}));
    harness
        .run_atomic(&mut server, &clock, &(), async |client, _clk, ()| {
            let api: Api<Secret> = Api::namespaced(client, "default");
            let patch = json!({"stringData": {"tls.crt": "new"}});
            api.patch("tls-cert", &PatchParams::default(), &Patch::Merge(&patch))
                .await
                .expect("secret merge-patch")
        })
        .expect("secret merge-patch atomic");
    assert_eq!(
        server.get_object(&sec_key).unwrap()["stringData"]["tls.crt"],
        json!("new")
    );

    // Shape 2: provisioner.rs — Deployments/Secrets/PDBs/HPAs SSA +
    // non-forced REPLICAS_HANDOFF_FIELD_MANAGER co-ownership + omitted-field drop
    // preserving co-owned spec.replicas.
    let dep_key = ObjectKey::namespaced(deploy_gvr(), "default", "gw-dp");
    harness
        .run_atomic(&mut server, &clock, &(), async |client, _clk, ()| {
            let deps: Api<Deployment> = Api::namespaced(client.clone(), "default");
            let dep_body = json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "gw-dp", "namespace": "default"},
                "spec": {
                    "replicas": 2,
                    "paused": false,
                    "template": {
                        "spec": {
                            "containers": [
                                {"name": "proxy", "image": "envoy:v1", "ports": [{"containerPort": 8080, "protocol": "TCP"}]}
                            ]
                        }
                    }
                }
            });
            deps.patch("gw-dp", &PatchParams::apply("minkgw-provisioner").force(), &Patch::Apply(&dep_body))
                .await
                .expect("deployment SSA");

            // Non-forced co-ownership claim by REPLICAS_HANDOFF_FIELD_MANAGER with identical value.
            let handoff = json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "spec": {"replicas": 2}
            });
            deps.patch(
                "gw-dp",
                &PatchParams::apply(REPLICAS_HANDOFF_FIELD_MANAGER),
                &Patch::Apply(&handoff),
            )
            .await
            .expect("non-forced co-ownership claim");

            // Provisioner re-applies omitting both spec.replicas (co-owned) and spec.paused (sole-owned).
            let dep_without_replicas = json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "gw-dp", "namespace": "default"},
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {"name": "proxy", "image": "envoy:v2", "ports": [{"containerPort": 8080, "protocol": "TCP"}]}
                            ]
                        }
                    }
                }
            });
            deps.patch(
                "gw-dp",
                &PatchParams::apply("minkgw-provisioner").force(),
                &Patch::Apply(&dep_without_replicas),
            )
            .await
            .expect("provisioner omitted-field drop");

            // PDB and HPA SSA.
            let pdbs: Api<PodDisruptionBudget> = Api::namespaced(client.clone(), "default");
            pdbs.patch(
                "gw-pdb",
                &PatchParams::apply("minkgw-provisioner").force(),
                &Patch::Apply(&json!({
                    "apiVersion": "policy/v1",
                    "kind": "PodDisruptionBudget",
                    "metadata": {"name": "gw-pdb"},
                    "spec": {"minAvailable": 1}
                })),
            )
            .await
            .expect("pdb SSA");

            let hpas: Api<HorizontalPodAutoscaler> = Api::namespaced(client, "default");
            hpas.patch(
                "gw-hpa",
                &PatchParams::apply("minkgw-provisioner").force(),
                &Patch::Apply(&json!({
                    "apiVersion": "autoscaling/v2",
                    "kind": "HorizontalPodAutoscaler",
                    "metadata": {"name": "gw-hpa"},
                    "spec": {
                        "minReplicas": 1,
                        "maxReplicas": 5,
                        "metrics": [{"type": "Resource"}]
                    }
                })),
            )
            .await
            .expect("hpa SSA");
        })
        .expect("provisioner shape");

    let dep_obj = server.get_object(&dep_key).unwrap();
    assert_eq!(
        dep_obj["spec"]["replicas"],
        json!(2),
        "co-owned spec.replicas must survive"
    );
    assert!(
        dep_obj["spec"].get("paused").is_none(),
        "unshared omitted spec.paused must be pruned"
    );
    assert_eq!(
        dep_obj["spec"]["template"]["spec"]["containers"][0]["image"],
        json!("envoy:v2")
    );
    assert!(
        server
            .get_object(&ObjectKey::namespaced(pdb_gvr(), "default", "gw-pdb"))
            .is_some()
    );
    assert!(
        server
            .get_object(&ObjectKey::namespaced(hpa_gvr(), "default", "gw-hpa"))
            .is_some()
    );

    // Shape 3: service_lifecycle.rs — Services SSA with RV CAS + merge-patch managedFields prune.
    let svc_key = ObjectKey::namespaced(svc_gvr(), "default", "gw-svc");
    let svc_create = server.handle_http(
        &ssa_req(
            "/api/v1/namespaces/default/services/gw-svc?fieldManager=svc-mgr&force=true",
            &json!({
                "spec": {
                    "type": "ClusterIP",
                    "ports": [{"port": 80, "protocol": "TCP", "name": "http"}]
                }
            }),
        ),
        &clock,
    );
    assert_eq!(svc_create.status, 201);
    let svc_rv = parse_body(&svc_create.body)["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();

    // Stale RV on Service SSA returns 409 Conflict.
    let svc_stale = server.handle_http(
        &ssa_req(
            "/api/v1/namespaces/default/services/gw-svc?fieldManager=svc-mgr&force=true",
            &json!({
                "metadata": {"resourceVersion": "1"},
                "spec": {"type": "NodePort"}
            }),
        ),
        &clock,
    );
    assert_eq!(svc_stale.status, 409);

    // Matching RV succeeds.
    let svc_ok = server.handle_http(
        &ssa_req(
            "/api/v1/namespaces/default/services/gw-svc?fieldManager=svc-mgr&force=true",
            &json!({
                "metadata": {"resourceVersion": svc_rv},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP", "name": "http"}]
                }
            }),
        ),
        &clock,
    );
    assert_eq!(svc_ok.status, 200);

    // Merge-patch pruning metadata.managedFields persists even when nothing else changes.
    let prune_resp = server.handle_http(
        &merge_req(
            "/api/v1/namespaces/default/services/gw-svc",
            &json!({"metadata": {"managedFields": []}}),
        ),
        &clock,
    );
    assert_eq!(prune_resp.status, 200);
    assert!(
        server.get_object(&svc_key).unwrap()["metadata"]
            .get("managedFields")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)),
        "merge-patch managedFields prune must persist"
    );

    // Verify typed Service client works too.
    let svc_typed: Service = harness
        .run_atomic(&mut server, &clock, &(), async |client, _clk, ()| {
            Api::<Service>::namespaced(client, "default")
                .get("gw-svc")
                .await
                .expect("get svc")
        })
        .expect("get svc");
    assert_eq!(svc_typed.metadata.name.as_deref(), Some("gw-svc"));

    // Shape 4: status.rs — /status subresource SSA with RV CAS + omitted-field removal.
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "status-w");
    server.seed_object(w_key.clone(), json!({"spec": {"replicas": 1}}));
    let w_rv = server.get_object(&w_key).unwrap()["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/status-w/status?fieldManager=st-mgr&force=true",
                    &json!({"metadata": {"resourceVersion": "999"}, "status": {"phase": "Bad"}}),
                ),
                &clock,
            )
            .status,
        409
    );
    let st_ssa1 = server.handle_http(
        &ssa_req(
            "/apis/example.io/v1/namespaces/default/widgets/status-w/status?fieldManager=st-mgr&force=true",
            &json!({
                "metadata": {"resourceVersion": w_rv},
                "status": {"phase": "Ready", "note": "temp"}
            }),
        ),
        &clock,
    );
    assert_eq!(st_ssa1.status, 200);
    assert_eq!(
        server.get_object(&w_key).unwrap()["status"]["note"],
        json!("temp")
    );
    let st_ssa2 = server.handle_http(
        &ssa_req(
            "/apis/example.io/v1/namespaces/default/widgets/status-w/status?fieldManager=st-mgr&force=true",
            &json!({"status": {"phase": "Ready"}}),
        ),
        &clock,
    );
    assert_eq!(st_ssa2.status, 200);
    assert!(
        server.get_object(&w_key).unwrap()["status"]
            .get("note")
            .is_none()
    );

    // Shape 5: General SSA (disjoint, force=false 409 conflict, force=true takeover,
    // Atomic / Set / MapByKeys topologies, unknown topology, strategic-merge-patch).
    let tw_key = ObjectKey::namespaced(widget_gvr(), "default", "topo-w");
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/topo-w?fieldManager=mgr-a",
                    &json!({
                        "spec": {
                            "alpha": "one",
                            "atomicItems": [1, 2],
                            "setTags": ["a", "b"],
                            "mapEntries": [{"name": "e1", "val": "v1"}, {"name": "e2", "val": "v2"}]
                        }
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    // Disjoint apply by mgr-b merges cleanly.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/topo-w?fieldManager=mgr-b",
                    &json!({
                        "spec": {
                            "beta": "two",
                            "setTags": ["c"],
                            "mapEntries": [{"name": "e3", "val": "v3"}]
                        }
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    let tw = server.get_object(&tw_key).unwrap();
    assert_eq!(tw["spec"]["alpha"], json!("one"));
    assert_eq!(tw["spec"]["beta"], json!("two"));
    assert_eq!(tw["spec"]["setTags"], json!(["a", "b", "c"]));
    assert_eq!(tw["spec"]["mapEntries"].as_array().map(Vec::len), Some(3));

    // force=false conflict on differing value -> 409.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/topo-w?fieldManager=mgr-b",
                    &json!({"spec": {"alpha": "conflict"}}),
                ),
                &clock,
            )
            .status,
        409
    );
    // force=true takeover succeeds and replaces atomic array + prunes mgr-a omitted entries.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/topo-w?fieldManager=mgr-b&force=true",
                    &json!({
                        "spec": {
                            "alpha": "taken",
                            "atomicItems": [9],
                            "setTags": ["c"],
                            "mapEntries": [{"name": "e1", "val": "v1-new"}, {"name": "e3", "val": "v3"}]
                        }
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    let tw = server.get_object(&tw_key).unwrap();
    assert_eq!(tw["spec"]["alpha"], json!("taken"));
    assert_eq!(tw["spec"]["atomicItems"], json!([9]));

    // mgr-a omits e2 and tag "b" -> pruned; e1 stays because mgr-b co-owns it.
    server.handle_http(
        &ssa_req(
            "/apis/example.io/v1/namespaces/default/widgets/topo-w?fieldManager=mgr-a",
            &json!({"spec": {"setTags": ["a"]}}),
        ),
        &clock,
    );
    let tw = server.get_object(&tw_key).unwrap();
    assert_eq!(tw["spec"]["setTags"], json!(["a", "c"]));
    let entry_names: Vec<&str> = tw["spec"]["mapEntries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert!(entry_names.contains(&"e1"));
    assert!(entry_names.contains(&"e3"));
    assert!(!entry_names.contains(&"e2"));

    // Missing fieldManager -> 400, non-JSON SSA body -> gap, non-object SSA body -> gap.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/topo-w",
                    &json!({})
                ),
                &clock,
            )
            .status,
        400
    );
    let mut bad_ssa = InMemoryApiServer::new(registry_with_crds());
    assert_eq!(
        bad_ssa
            .handle_http(
                &CapturedRequest {
                    method: "PATCH".into(),
                    uri: "/apis/example.io/v1/namespaces/default/widgets/x?fieldManager=m".into(),
                    headers: vec![("content-type".into(), "application/apply-patch+yaml".into())],
                    body: b"not: [yaml".to_vec(),
                },
                &clock,
            )
            .status,
        500
    );
    assert!(bad_ssa.take_modeling_gap().is_some());

    // Unknown list topology latches modeling_gap.
    let mut unk_topo = InMemoryApiServer::new(registry_with_crds());
    assert_eq!(
        unk_topo
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/x?fieldManager=m",
                    &json!({"spec": {"unregisteredList": [1, 2]}}),
                ),
                &clock,
            )
            .status,
        500
    );
    assert!(
        unk_topo
            .take_modeling_gap()
            .unwrap()
            .0
            .contains("unknown SSA list topology")
    );

    // StrategicMergePatch latches modeling_gap.
    let mut smp = InMemoryApiServer::new(registry_with_crds());
    smp.seed_object(
        ObjectKey::namespaced(widget_gvr(), "default", "s1"),
        json!({}),
    );
    assert_eq!(
        smp.handle_http(
            &req(
                "PATCH",
                "/apis/example.io/v1/namespaces/default/widgets/s1",
                Some("application/strategic-merge-patch+json"),
                Some(&json!({"spec": {"a": 1}})),
            ),
            &clock,
        )
        .status,
        500
    );
    assert!(
        smp.take_modeling_gap()
            .unwrap()
            .0
            .contains("strategic-merge-patch")
    );
}

// ---------------------------------------------------------------------------
// 6. eq_without_rv_and_managed + last_changed_paths + PeriodicWriteRule
// ---------------------------------------------------------------------------

#[test]
fn eq_without_rv_and_managed_and_periodic_write_diff_ledger() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let mut clock = ManualClock::new(1_700_000_000);
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "periodic");
    server.seed_object(
        w_key.clone(),
        json!({
            "status": {
                "lastRunAt": clock.now_rfc3339(),
                "nextRunAt": "2023-11-14T22:14:20Z",
                "conditions": [{
                    "type": "Ready",
                    "status": "True",
                    "lastTransitionTime": clock.now_rfc3339()
                }]
            }
        }),
    );
    let before = server.get_object(&w_key).unwrap().clone();

    let rule = PeriodicWriteRule {
        step_name: "periodic_refresh",
        allowed_pointers: &["/status/lastRunAt", "/status/nextRunAt"],
        min_interval_secs: 60,
    };

    // Allowed periodic write touching only /status/lastRunAt and /status/nextRunAt.
    clock.advance_secs(60);
    server.reset_step_ledger();
    server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/widgets/periodic/status",
            &json!({"status": {"lastRunAt": clock.now_rfc3339(), "nextRunAt": "2023-11-14T22:15:20Z"}}),
        ),
        &clock,
    );
    let changed: Vec<&str> = server
        .last_changed_paths()
        .iter()
        .flat_map(|(_, ps)| ps.iter().map(String::as_str))
        .collect();
    assert_eq!(changed, vec!["/status/lastRunAt", "/status/nextRunAt"]);
    assert!(rule.allows(&PeriodicWriteCheck {
        step_name: "periodic_refresh",
        due_before_write: true,
        created_or_deleted_objects: false,
        changed_pointers: &changed,
        due_after_write: false,
        now_secs: clock.unix_secs(),
        next_deadline_after_write: Some(clock.unix_secs() + 60),
    }));

    // Updating only lastTransitionTime is NOT ignored by eq_without_rv_and_managed
    // and is rejected by PeriodicWriteRule.
    clock.advance_secs(10);
    server.reset_step_ledger();
    server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/widgets/periodic/status",
            &json!({
                "status": {
                    "conditions": [{
                        "type": "Ready",
                        "status": "True",
                        "lastTransitionTime": clock.now_rfc3339()
                    }]
                }
            }),
        ),
        &clock,
    );
    let after = server.get_object(&w_key).unwrap().clone();
    assert!(!eq_without_rv_and_managed(&before, &after));
    let ltt_changed: Vec<&str> = server
        .last_changed_paths()
        .iter()
        .flat_map(|(_, ps)| ps.iter().map(String::as_str))
        .collect();
    assert!(ltt_changed.contains(&"/status/conditions/0/lastTransitionTime"));
    assert!(!rule.allows(&PeriodicWriteCheck {
        step_name: "periodic_refresh",
        due_before_write: true,
        created_or_deleted_objects: false,
        changed_pointers: &ltt_changed,
        due_after_write: false,
        now_secs: clock.unix_secs(),
        next_deadline_after_write: Some(clock.unix_secs() + 60),
    }));
}

// ---------------------------------------------------------------------------
// 7. RV ranks, counter ranks, SmallDiffBucket, and TimeRelations
// ---------------------------------------------------------------------------

#[test]
fn rv_domains_counter_domains_small_diff_bucket_and_time_relations() {
    let mut domains = RvDomainTable::new();
    let gvr = widget_gvr();
    domains.record(&gvr, "0");
    domains.record(&gvr, "2");
    domains.record(&gvr, "10");
    domains.record_value(&gvr, RvValue::parse("opaque"));
    assert_eq!(domains.rank(&gvr, None).unwrap(), 0);
    assert_eq!(domains.rank(&gvr, Some("0")).unwrap(), 1);
    assert!(domains.rank(&gvr, Some("2")).unwrap() < domains.rank(&gvr, Some("10")).unwrap());
    assert!(domains.rank(&gvr, Some("999")).is_err());

    let mut counters = CounterDomainTable::new();
    let cdom = "example.io/v1/widgets:generation";
    counters.record(cdom, 0);
    counters.record(cdom, 1);
    counters.record(cdom, 3);
    assert_eq!(counters.rank(cdom, None).unwrap(), 0);
    assert_eq!(counters.rank(cdom, Some(0)).unwrap(), 1);
    assert!(counters.rank(cdom, Some(1)).unwrap() < counters.rank(cdom, Some(3)).unwrap());
    assert!(counters.rank(cdom, Some(99)).is_err());

    // Reversed write order across two objects changes relative RV ranking in ServerStateKey.
    let clock = ManualClock::new(100);
    let k1 = ObjectKey::namespaced(gvr.clone(), "default", "a");
    let k2 = ObjectKey::namespaced(gvr.clone(), "default", "b");

    let mut s_ab = InMemoryApiServer::new(registry_with_crds());
    s_ab.seed_object(k1.clone(), json!({"metadata": {"generation": 2}, "status": {"observedGeneration": 1, "deadline": 120}}));
    s_ab.seed_object(
        k2.clone(),
        json!({"metadata": {"generation": 3}, "status": {"observedGeneration": 1, "deadline": 80}}),
    );
    s_ab.enqueue_initial_list(&gvr);

    let mut s_ba = InMemoryApiServer::new(registry_with_crds());
    s_ba.seed_object(
        k2.clone(),
        json!({"metadata": {"generation": 3}, "status": {"observedGeneration": 1, "deadline": 80}}),
    );
    s_ba.seed_object(k1.clone(), json!({"metadata": {"generation": 2}, "status": {"observedGeneration": 1, "deadline": 120}}));
    s_ba.enqueue_initial_list(&gvr);

    let mut rv_dom = RvDomainTable::new();
    rv_dom.record_from_server(&s_ab);
    rv_dom.record_from_server(&s_ba);
    let mut ctr_dom = CounterDomainTable::new();
    ctr_dom.record_from_server(&s_ab);
    ctr_dom.record_from_server(&s_ba);

    let tr = TimeRelations::new(100)
        .with_deadline("/status/deadline")
        .with_timestamp("/status/conditions/*/lastTransitionTime");
    let key_ab = s_ab.project_state_key(&rv_dom, &ctr_dom, &tr).unwrap();
    let key_ba = s_ba.project_state_key(&rv_dom, &ctr_dom, &tr).unwrap();
    assert_ne!(key_ab, key_ba);
    assert_ne!(hash_of(&key_ab), hash_of(&key_ba));

    // SmallDiffBucket {<0, 0, 1, >1} interaction.
    let mut buckets = HashSet::new();
    for (live, obs, expected) in [
        (0, 1, SmallDiffBucket::Lt),
        (1, 1, SmallDiffBucket::Zero),
        (2, 1, SmallDiffBucket::One),
        (3, 1, SmallDiffBucket::GtOne),
    ] {
        let b = SmallDiffBucket::from_live_and_persisted(live, obs);
        assert_eq!(b, expected);
        buckets.insert(b);
    }
    assert_eq!(buckets.len(), 4);
    assert_eq!(clock.unix_secs(), 100);
}

// ---------------------------------------------------------------------------
// 8. Watch relist replay & ApiFault injection
// ---------------------------------------------------------------------------

#[test]
fn enqueue_initial_list_clears_stale_watch_backlog_and_preserves_other_gvrs() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);
    let cm1_key = ObjectKey::namespaced(cm_gvr(), "default", "cm1");
    let cm2_key = ObjectKey::namespaced(cm_gvr(), "default", "cm2");
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "w1");

    // Seed objects, then mutate cm1 (MODIFIED), create+delete cm2 (ADDED/DELETED),
    // and mutate w1 on a different GVR to confirm cross-GVR isolation.
    server.seed_object(cm1_key.clone(), json!({"data": {"a": "1"}}));
    server.seed_object(w_key.clone(), json!({"spec": {"v": 1}}));

    let patch_cm1 = server.handle_http(
        &merge_req(
            "/api/v1/namespaces/default/configmaps/cm1",
            &json!({"data": {"a": "2"}}),
        ),
        &clock,
    );
    assert_eq!(patch_cm1.status, 200);
    let cm1_rv = server.get_object(&cm1_key).unwrap()["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();

    let create_cm2 = server.handle_http(
        &req(
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some("application/json"),
            Some(&json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm2"}})),
        ),
        &clock,
    );
    assert_eq!(create_cm2.status, 201);
    let del_cm2 = server.handle_http(
        &req(
            "DELETE",
            "/api/v1/namespaces/default/configmaps/cm2",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(del_cm2.status, 200);
    assert!(server.get_object(&cm2_key).is_none());

    let patch_w1 = server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/widgets/w1",
            &json!({"spec": {"v": 2}}),
        ),
        &clock,
    );
    assert_eq!(patch_w1.status, 200);

    // Relist configmaps: only the current cm1 snapshot ADDED event remains.
    server.enqueue_initial_list(&cm_gvr());
    let ev = server
        .pop_watch(&cm_gvr())
        .expect("synthetic ADDED for cm1");
    assert_eq!(ev.event_type, "ADDED");
    assert_eq!(ev.key, cm1_key);
    assert_eq!(ev.resource_version, cm1_rv);
    assert_eq!(ev.object.as_ref().unwrap()["data"]["a"], json!("2"));
    assert!(server.pop_watch(&cm_gvr()).is_none());

    // Other GVR watch event is untouched.
    let w_ev = server
        .pop_watch(&widget_gvr())
        .expect("widget MODIFIED event must be preserved");
    assert_eq!(w_ev.event_type, "MODIFIED");
    assert_eq!(w_ev.key, w_key);
    assert!(!server.has_pending_watches());

    // Delete cm1 (queues DELETED), then relist empty collection: queue is cleared.
    let del_cm1 = server.handle_http(
        &req(
            "DELETE",
            "/api/v1/namespaces/default/configmaps/cm1",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(del_cm1.status, 200);
    assert!(server.has_pending_watches());
    server.enqueue_initial_list(&cm_gvr());
    assert!(server.pop_watch(&cm_gvr()).is_none());
    assert!(!server.has_pending_watches());
}

#[test]
fn watch_relist_replay_and_fault_injection() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);
    let key = ObjectKey::namespaced(cm_gvr(), "default", "cm1");
    server.seed_object(key.clone(), json!({"data": {"a": "1"}}));

    assert!(!server.has_pending_watches());
    server.enqueue_initial_list(&cm_gvr());
    assert!(server.has_pending_watches());
    let ev = server.pop_watch(&cm_gvr()).expect("initial ADDED event");
    assert_eq!(ev.event_type, "ADDED");
    assert_eq!(ev.key, key);
    assert!(!server.has_pending_watches());

    // Streaming watch endpoint latches modeling_gap.
    assert_eq!(
        server
            .handle_http(
                &req("GET", "/api/v1/configmaps?watch=true", None, None),
                &clock
            )
            .status,
        500
    );
    assert!(server.take_modeling_gap().is_some());

    // Countdown faults (skip_writes=true) for 500, 429, 409, 403.
    server.inject_fault(ApiFault::ServerError500, true, Some(0)); // no-op
    for (fault, code) in [
        (ApiFault::ServerError500, 500),
        (ApiFault::TooManyRequests429, 429),
        (ApiFault::Conflict409, 409),
        (ApiFault::Forbidden403, 403),
    ] {
        server.inject_fault(fault, true, Some(1));
        assert_eq!(
            server
                .handle_http(
                    &merge_req(
                        "/api/v1/namespaces/default/configmaps/cm1",
                        &json!({"data": {"a": "blocked"}})
                    ),
                    &clock,
                )
                .status,
            code
        );
        assert_eq!(server.get_object(&key).unwrap()["data"]["a"], json!("1"));
    }

    // Post-write fault (skip_writes=false) commits write and still returns fault status.
    server.inject_fault(ApiFault::ServerError500, false, Some(1));
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/api/v1/namespaces/default/configmaps/cm1",
                    &json!({"data": {"a": "committed"}})
                ),
                &clock,
            )
            .status,
        500
    );
    assert_eq!(
        server.get_object(&key).unwrap()["data"]["a"],
        json!("committed")
    );

    // Sticky fault fires repeatedly until clear_faults().
    server.inject_fault(ApiFault::TooManyRequests429, true, None);
    for _ in 0..3 {
        assert_eq!(
            server
                .handle_http(
                    &req(
                        "GET",
                        "/api/v1/namespaces/default/configmaps/cm1",
                        None,
                        None
                    ),
                    &clock
                )
                .status,
            429
        );
    }
    server.clear_faults();
    assert_eq!(
        server
            .handle_http(
                &req(
                    "GET",
                    "/api/v1/namespaces/default/configmaps/cm1",
                    None,
                    None
                ),
                &clock
            )
            .status,
        200
    );
}

// ---------------------------------------------------------------------------
// 9. TransportMode::Step, JsonBodyProjector, ControllerRestart, typed Cupel
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ClockAdvanceStepModel {
    server: InMemoryApiServer,
    clock: ManualClock,
    replay: Option<StepReplay<String>>,
    advanced_once: bool,
    done: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClockAdvanceStep {
    RunStep,
    AdvanceClockUser,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ClockAdvanceKey {
    server_rv: u64,
    phase: u8,
    exchanges_len: usize,
    advanced: bool,
    stamp_present: bool,
    pending_present: bool,
}

impl EsrModel for ClockAdvanceStepModel {
    type Context = KubeHarness;
    type Step = ClockAdvanceStep;
    type StateKey = ClockAdvanceKey;
    type Observable = String;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        let stamp_present = self
            .server
            .get_object(&ObjectKey::namespaced(cm_gvr(), "default", "cm-step"))
            .and_then(|o| o.pointer("/data/builtAt"))
            .is_some();
        Ok(ClockAdvanceKey {
            server_rv: self.server.current_rv(),
            phase: if self.done {
                2
            } else if self
                .replay
                .as_ref()
                .is_some_and(|r| r.pending_request.is_some())
            {
                1
            } else {
                0
            },
            exchanges_len: self.replay.as_ref().map_or(0, |r| r.exchanges.len()),
            advanced: self.advanced_once,
            stamp_present,
            pending_present: self
                .replay
                .as_ref()
                .is_some_and(|r| r.pending_request.is_some()),
        })
    }

    fn observable(&self) -> Self::Observable {
        self.server
            .get_object(&ObjectKey::namespaced(cm_gvr(), "default", "cm-step"))
            .and_then(|o| o.pointer("/data/builtAt"))
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_string()
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if self.done {
            return Vec::new();
        }
        let mut steps = vec![ClockAdvanceStep::RunStep];
        if !self.advanced_once
            && self
                .replay
                .as_ref()
                .is_some_and(|r| r.pending_request.is_some())
        {
            steps.push(ClockAdvanceStep::AdvanceClockUser);
        }
        steps
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            ClockAdvanceStep::RunStep => EdgeKind::System,
            ClockAdvanceStep::AdvanceClockUser => EdgeKind::User,
        }
    }

    fn apply(
        &mut self,
        harness: &mut Self::Context,
        step: &Self::Step,
    ) -> Result<StepOutcome, Inconclusive> {
        match step {
            ClockAdvanceStep::AdvanceClockUser => {
                self.clock.advance_secs(30);
                self.advanced_once = true;
                Ok(StepOutcome::no_op())
            }
            ClockAdvanceStep::RunStep => {
                self.server.reset_step_ledger();
                let replay = self.replay.take().expect("active replay");
                let run = harness.run_step(
                    &mut self.server,
                    &self.clock,
                    &replay,
                    async |client, clk, name| {
                        let api: Api<ConfigMap> = Api::namespaced(client, "default");
                        let _cm = api.get(name).await.expect("get cm");
                        let built_at = clk.now_rfc3339();
                        let patch = json!({"data": {"builtAt": built_at}});
                        api.patch(name, &PatchParams::default(), &Patch::Merge(&patch))
                            .await
                            .expect("patch cm");
                    },
                )?;
                match run {
                    StepRun::Paused(next) => self.replay = Some(next),
                    StepRun::Finished(()) => self.done = true,
                }
                Ok(if self.server.mutated_server() {
                    StepOutcome::mutated()
                } else {
                    StepOutcome::no_op()
                })
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        let mut s = InMemoryApiServer::new(registry_with_crds());
        s.seed_object(
            ObjectKey::namespaced(cm_gvr(), "default", "cm-step"),
            json!({}),
        );
        Self {
            server: s,
            clock: ManualClock::new(100),
            replay: Some(StepReplay::new("cm-step".into())),
            advanced_once: false,
            done: false,
        }
    }
}

#[test]
fn step_mode_clock_advance_divergence_restart_and_body_projector() {
    // (a) Advancing ManualClock at a paused PATCH via budgeted EdgeKind::User step:
    // no false Livelock; original body built at T=100 reaches storage.
    let mut base_server = InMemoryApiServer::new(registry_with_crds());
    base_server.seed_object(
        ObjectKey::namespaced(cm_gvr(), "default", "cm-step"),
        json!({}),
    );
    let model = ClockAdvanceStepModel {
        server: base_server,
        clock: ManualClock::new(100),
        replay: Some(StepReplay::new("cm-step".into())),
        advanced_once: false,
        done: false,
    };
    let mut harness = KubeHarness::new("default");
    let report = explore_model_with_context(
        model,
        &mut harness,
        ExploreConfig {
            max_states: 64,
            oracle_max_steps: 16,
            check_bisimulation: false,
        },
    );
    report.assert_converges();

    // (b) Rebuilt request differing from pending_request -> Err(Inconclusive).
    let mut s = InMemoryApiServer::new(registry_with_crds());
    let key = ObjectKey::namespaced(cm_gvr(), "default", "cm-div");
    s.seed_object(key.clone(), json!({}));
    let clock = ManualClock::new(100);
    let r0 = StepReplay::new("cm-div".to_string());
    let StepRun::Paused(mut r1) = harness
        .run_step(&mut s, &clock, &r0, async |client, clk, name| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            let ts = clk.now_rfc3339();
            let _ = api
                .patch(
                    name,
                    &PatchParams::default(),
                    &Patch::Merge(&json!({"data": {"t": ts}})),
                )
                .await;
        })
        .expect("pause")
    else {
        panic!("expected Paused");
    };
    let original_pending = r1.pending_request.clone().expect("pending patch");
    let div_err = harness
        .run_step(&mut s, &clock, &r1, async |client, clk, name| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            let _ = clk.now_rfc3339();
            let _ = api
                .patch(
                    name,
                    &PatchParams::default(),
                    &Patch::Merge(&json!({"data": {"t": "different"}})),
                )
                .await;
        })
        .unwrap_err();
    assert!(
        div_err.0.contains("pause-point request mismatch"),
        "got: {div_err}"
    );

    // (c) Clock-read count mismatch (extra clock read + unconsumed sample + non-empty initial).
    let mut bad_init = StepReplay::new("cm-div".to_string());
    bad_init.clock_reads.push(ClockSample {
        unix_secs: 100,
        rfc3339: clock.now_rfc3339(),
    });
    assert!(
        harness
            .run_step(&mut s, &clock, &bad_init, async |_, _, _| {})
            .is_err()
    );
    let extra_clk_err = harness
        .run_step(&mut s, &clock, &r1, async |client, clk, name| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            let _ = clk.now_rfc3339();
            let _ = clk.now_rfc3339(); // exhausts 1 recorded sample
            let _ = api
                .patch(
                    name,
                    &PatchParams::default(),
                    &Patch::Merge(&json!({"data": {"t": "x"}})),
                )
                .await;
        })
        .unwrap_err();
    assert!(extra_clk_err.0.contains("clock_reads") || extra_clk_err.0.contains("mismatch"));
    r1.clock_reads.push(ClockSample {
        unix_secs: 100,
        rfc3339: clock.now_rfc3339(),
    });
    let unconsumed_err = harness
        .run_step(&mut s, &clock, &r1, async |client, clk, name| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            let ts = clk.now_rfc3339();
            let _ = api
                .patch(
                    name,
                    &PatchParams::default(),
                    &Patch::Merge(&json!({"data": {"t": ts}})),
                )
                .await;
        })
        .unwrap_err();
    assert!(
        unconsumed_err.0.contains("unconsumed clock_reads"),
        "got: {unconsumed_err}"
    );

    // (d) ControllerRestart mid-pause: branch dropped vs delayed in-flight delivery
    // via dispatch_captured landing after enqueue_initial_list.
    let mut s_dropped = s.clone();
    let mut s_delayed = s.clone();
    s_dropped.enqueue_initial_list(&cm_gvr());
    s_delayed.enqueue_initial_list(&cm_gvr());
    s_delayed
        .dispatch_captured(&original_pending, &ManualClock::new(200))
        .expect("delayed dispatch");
    assert!(s_dropped.get_object(&key).unwrap().get("data").is_none());
    assert_eq!(
        s_delayed.get_object(&key).unwrap()["data"]["t"],
        json!("1970-01-01T00:01:40Z")
    );
    assert!(s_dropped.pop_watch(&cm_gvr()).is_some());
    assert!(s_delayed.pop_watch(&cm_gvr()).is_some());

    // dispatch_captured returns Err(Inconclusive) on modeling gap.
    let bad_req = req("GET", "/api/v1/namespaces/default/pods/p1", None, None);
    assert!(s_delayed.dispatch_captured(&bad_req, &clock).is_err());

    // (e) ReplayBodyProjector / JsonBodyProjector: empty valid, JSON canonical, non-JSON Err.
    let proj = JsonBodyProjector;
    let mut rv_dom = RvDomainTable::new();
    rv_dom.record(&cm_gvr(), "5");
    let mut ctr_dom = CounterDomainTable::new();
    ctr_dom.record("core/v1/configmaps:generation", 1);
    let tr = TimeRelations::new(100).with_timestamp("/status/deadline");
    assert_eq!(
        proj.project_body(
            true,
            "GET",
            "/api/v1/namespaces/default/configmaps/cm-div",
            b"",
            &rv_dom,
            &ctr_dom,
            &tr
        )
        .unwrap(),
        JsonBodyKey::Empty
    );
    let j1 = br#"{"b":2,"a":1,"metadata":{"resourceVersion":"5","generation":1,"deletionTimestamp":"1970-01-01T00:01:40Z","managedFields":[{"manager":"m","time":"1970-01-01T00:00:00Z"}]},"status":{"observedGeneration":1,"deadline":90,"conditions":[{"type":"Ready","lastTransitionTime":"1970-01-01T00:01:40Z"}]}}"#;
    let j2 = br#"{"a":1,"b":2,"metadata":{"resourceVersion":"5","generation":1,"deletionTimestamp":"1970-01-01T00:01:40Z","managedFields":[{"manager":"m","time":"1970-01-01T00:05:00Z"}]},"status":{"observedGeneration":1,"deadline":95,"conditions":[{"type":"Ready","lastTransitionTime":"1970-01-01T00:01:40Z"}]}}"#;
    assert_eq!(
        proj.project_body(
            false,
            "GET",
            "/api/v1/namespaces/default/configmaps/cm-div",
            j1,
            &rv_dom,
            &ctr_dom,
            &tr
        )
        .unwrap(),
        proj.project_body(
            false,
            "GET",
            "/api/v1/namespaces/default/configmaps/cm-div",
            j2,
            &rv_dom,
            &ctr_dom,
            &tr
        )
        .unwrap()
    );
    assert!(
        proj.project_body(
            true,
            "PATCH",
            "/api/v1/namespaces/default/configmaps/cm-div",
            b"not-json",
            &rv_dom,
            &ctr_dom,
            &tr
        )
        .is_err()
    );
    // List payload projection + URI resourceVersion ranking.
    let list_body =
        br#"{"metadata":{"resourceVersion":"5"},"items":[{"metadata":{"resourceVersion":"5"}}]}"#;
    assert!(
        proj.project_body(
            false,
            "GET",
            "/api/v1/namespaces/default/configmaps?resourceVersion=5",
            list_body,
            &rv_dom,
            &ctr_dom,
            &tr
        )
        .is_ok()
    );
    let captured_with_rv = req(
        "GET",
        "/api/v1/namespaces/default/configmaps?resourceVersion=5",
        None,
        None,
    );
    let key_with_rv = captured_with_rv
        .project_key(&rv_dom, &ctr_dom, &tr, &proj)
        .unwrap();
    assert!(key_with_rv.uri.contains("resourceVersion=rank:1"));

    // (f) Typed k8s-openapi compile & runtime smoke test with StepReplay<Arc<cupeler_types::Cupel>>.
    let mut cs = InMemoryApiServer::new(registry_with_crds());
    let cupel = Arc::new(sample_cupel("default", "cpl-typed"));
    cs.seed_object(
        ObjectKey::namespaced(cupel_gvr(), "default", "cpl-typed"),
        serde_json::to_value(&*cupel).unwrap(),
    );
    let replay_typed = StepReplay::new(Arc::clone(&cupel));
    let _mode_check = TransportMode::Step {
        replay: replay_typed.clone(),
    };
    let _mode_atomic: TransportMode<Arc<Cupel>> = TransportMode::Atomic;
    assert!(format!("{harness:?}").contains("KubeHarness"));

    let StepRun::Paused(paused_typed) = harness
        .run_step(&mut cs, &clock, &replay_typed, async |client, _clk, obj| {
            let api: Api<Cupel> = Api::namespaced(client, "default");
            let _ = api.get(obj.metadata.name.as_deref().unwrap()).await;
        })
        .expect("typed Cupel run_step")
    else {
        panic!("expected Paused");
    };
    let mut cr_dom = RvDomainTable::new();
    cr_dom.record_from_server(&cs);
    let mut cc_dom = CounterDomainTable::new();
    cc_dom.record_from_server(&cs);
    let projected = paused_typed
        .project_key(
            &cr_dom,
            &cc_dom,
            &TimeRelations::new(100),
            &JsonBodyProjector,
            |c| (c.metadata.namespace.clone(), c.metadata.name.clone()),
        )
        .expect("project typed Cupel StepReplayKey");
    assert_eq_and_hash(&projected, &projected);
}

// ---------------------------------------------------------------------------
// 10. Model-level fail-closed Inconclusive gap-latch tests (both modes)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum GapKind {
    UnknownSsaTopology,
    ConcurrentMutatingOverlap,
    UnregisteredBuiltin,
    ReplayDivergence,
    NonJsonBodyProjector,
    MaxStatesExhausted,
}

#[derive(Clone, Debug)]
struct GapModel {
    kind: GapKind,
    use_step: bool,
    server: InMemoryApiServer,
    clock: ManualClock,
    replay: StepReplay<String>,
    step_count: usize,
}

impl GapModel {
    fn new(kind: GapKind, use_step: bool) -> Self {
        let mut server = InMemoryApiServer::new(registry_with_crds());
        server.seed_object(
            ObjectKey::namespaced(widget_gvr(), "default", "w1"),
            json!({}),
        );
        let mut replay = StepReplay::new("w1".into());
        if matches!(kind, GapKind::ReplayDivergence) {
            replay.pending_request = Some(req(
                "GET",
                "/apis/example.io/v1/namespaces/default/widgets/other",
                None,
                None,
            ));
        } else if matches!(kind, GapKind::NonJsonBodyProjector) {
            replay.pending_request = Some(CapturedRequest {
                method: "PATCH".into(),
                uri: "/apis/example.io/v1/namespaces/default/widgets/w1".into(),
                headers: Vec::new(),
                body: b"not-json".to_vec(),
            });
        }
        Self {
            kind,
            use_step,
            server,
            clock: ManualClock::new(100),
            replay,
            step_count: 0,
        }
    }
}

impl EsrModel for GapModel {
    type Context = KubeHarness;
    type Step = ();
    type StateKey = (usize, u64);
    type Observable = usize;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        if matches!(self.kind, GapKind::NonJsonBodyProjector) {
            let _ = self.replay.project_key(
                &RvDomainTable::new(),
                &CounterDomainTable::new(),
                &TimeRelations::new(100),
                &JsonBodyProjector,
                Clone::clone,
            )?;
        }
        Ok((self.step_count, self.server.current_rv()))
    }

    fn observable(&self) -> Self::Observable {
        self.step_count
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if self.step_count < 3 {
            vec![()]
        } else {
            Vec::new()
        }
    }

    fn edge_kind(_: &Self::Step) -> EdgeKind {
        EdgeKind::System
    }

    fn apply(
        &mut self,
        harness: &mut Self::Context,
        _: &Self::Step,
    ) -> Result<StepOutcome, Inconclusive> {
        let kind = self.kind;
        self.step_count += 1;
        let run = async |client: kube::Client, _clk: &dyn Clock, name: &String| {
            match kind {
                GapKind::UnknownSsaTopology => {
                    let api: Api<kube::api::DynamicObject> = Api::namespaced_with(
                        client,
                        "default",
                        &kube::discovery::ApiResource::from_gvk(
                            &kube::core::GroupVersionKind::gvk("example.io", "v1", "Widget"),
                        ),
                    );
                    let _ = api
                        .patch(
                            name,
                            &PatchParams::apply("m"),
                            &Patch::Apply(&json!({"spec": {"unknownArr": [1, 2]}})),
                        )
                        .await; // swallowed!
                }
                GapKind::ConcurrentMutatingOverlap => {
                    let api: Api<kube::api::DynamicObject> = Api::namespaced_with(
                        client,
                        "default",
                        &kube::discovery::ApiResource::from_gvk(
                            &kube::core::GroupVersionKind::gvk("example.io", "v1", "Widget"),
                        ),
                    );
                    let p = json!({"metadata": {"labels": {"k": "v"}}});
                    let _ = Join2::new(
                        api.patch(name, &PatchParams::default(), &Patch::Merge(&p)),
                        api.patch(name, &PatchParams::default(), &Patch::Merge(&p)),
                    )
                    .await; // swallowed!
                }
                GapKind::UnregisteredBuiltin => {
                    let api: Api<kube::api::DynamicObject> = Api::namespaced_with(
                        client,
                        "default",
                        &kube::discovery::ApiResource::from_gvk(
                            &kube::core::GroupVersionKind::gvk("batch", "v1", "Job"),
                        ),
                    );
                    let _ = api.get("job-1").await; // swallowed!
                }
                GapKind::ReplayDivergence => {
                    let api: Api<kube::api::DynamicObject> = Api::namespaced_with(
                        client,
                        "default",
                        &kube::discovery::ApiResource::from_gvk(
                            &kube::core::GroupVersionKind::gvk("example.io", "v1", "Widget"),
                        ),
                    );
                    let _ = api.get(name).await; // swallowed!
                }
                GapKind::NonJsonBodyProjector | GapKind::MaxStatesExhausted => {}
            }
        };

        if self.use_step {
            match harness.run_step(&mut self.server, &self.clock, &self.replay, run)? {
                StepRun::Paused(next) => self.replay = next,
                StepRun::Finished(()) => self.replay = StepReplay::new("w1".to_string()),
            }
        } else {
            harness.run_atomic(&mut self.server, &self.clock, &"w1".to_string(), run)?;
        }
        Ok(StepOutcome::no_op())
    }

    fn prepare_clean_start(&self) -> Self {
        self.clone()
    }
}

#[test]
fn fail_closed_inconclusive_latches_through_explore_model() {
    let mut harness = KubeHarness::new("default");
    let cfg = ExploreConfig {
        max_states: 16,
        oracle_max_steps: 8,
        check_bisimulation: false,
    };

    for use_step in [false, true] {
        for kind in [
            GapKind::UnknownSsaTopology,
            GapKind::ConcurrentMutatingOverlap,
            GapKind::UnregisteredBuiltin,
        ] {
            let report =
                explore_model_with_context(GapModel::new(kind, use_step), &mut harness, cfg);
            match report.outcome {
                EsrOutcome::Inconclusive {
                    reason: InconclusiveReason::ModelError(_),
                    ..
                } => {}
                other => {
                    panic!("expected ModelError for {kind:?} (step={use_step}), got {other:?}")
                }
            }
        }
    }

    // Replay divergence (Step mode).
    let div_report = explore_model_with_context(
        GapModel::new(GapKind::ReplayDivergence, true),
        &mut harness,
        cfg,
    );
    assert!(matches!(
        div_report.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::ModelError(_),
            ..
        }
    ));

    // Non-empty non-JSON ReplayBodyProjector failure.
    let body_report = explore_model_with_context(
        GapModel::new(GapKind::NonJsonBodyProjector, true),
        &mut harness,
        cfg,
    );
    assert!(matches!(
        body_report.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::ModelError(_),
            ..
        }
    ));

    // max_states exhaustion.
    let max_report = explore_model_with_context(
        GapModel::new(GapKind::MaxStatesExhausted, false),
        &mut harness,
        ExploreConfig {
            max_states: 1,
            oracle_max_steps: 8,
            check_bisimulation: false,
        },
    );
    assert!(matches!(
        max_report.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::MaxStatesExceeded { max_states: 1 },
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// 11. KubeHarness::new() stays non-paused; new_paused() starts paused
// ---------------------------------------------------------------------------

#[cfg(feature = "paused-time")]
#[test]
fn kube_harness_new_stays_non_paused_and_new_paused_starts_paused() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::{Duration, Instant};

    let mut plain = KubeHarness::new("default");
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(100);
    // KubeHarness::new does not enable Tokio's paused timer driver even under feature paused-time.
    let plain_res = catch_unwind(AssertUnwindSafe(|| {
        plain.run_atomic(&mut server, &clock, &(), async |_, _, _| {
            tokio::time::advance(Duration::from_secs(1)).await;
        })
    }));
    assert!(plain_res.is_err(), "KubeHarness::new must NOT start paused");

    // ServerRestoreGuard restored `server` cleanly even after panic.
    let mut paused = KubeHarness::new_paused("default");
    let start = Instant::now();
    paused
        .run_atomic(&mut server, &clock, &(), async |_, _, _| {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        })
        .expect("paused sleep");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "KubeHarness::new_paused must advance timers instantaneously"
    );
}

// ---------------------------------------------------------------------------
// 12. State isolation / aliasing check
// ---------------------------------------------------------------------------

#[test]
fn cloned_model_state_is_isolated_across_run_atomic_and_run_step() {
    let mut orig_server = InMemoryApiServer::new(registry_with_crds());
    orig_server.seed_object(
        ObjectKey::namespaced(cm_gvr(), "default", "iso"),
        json!({"data": {"v": "initial"}}),
    );
    let orig_replay = StepReplay::new("iso".to_string());
    let rv_dom = {
        let mut d = RvDomainTable::new();
        d.record_from_server(&orig_server);
        d
    };
    let ctr_dom = CounterDomainTable::new();
    let tr = TimeRelations::new(100);
    let orig_server_key = orig_server
        .project_state_key(&rv_dom, &ctr_dom, &tr)
        .unwrap();
    let orig_replay_key = orig_replay
        .project_key(&rv_dom, &ctr_dom, &tr, &JsonBodyProjector, Clone::clone)
        .unwrap();

    let mut cloned_server = orig_server.clone();
    let mut cloned_replay = orig_replay.clone();
    let mut harness = KubeHarness::new("default");
    let clock = ManualClock::new(100);

    harness
        .run_atomic(&mut cloned_server, &clock, &(), async |client, _clk, ()| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            api.patch(
                "iso",
                &PatchParams::default(),
                &Patch::Merge(&json!({"data": {"v": "atomic"}})),
            )
            .await
            .expect("atomic patch");
        })
        .expect("run_atomic clone");

    let StepRun::Paused(next_replay) = harness
        .run_step(
            &mut cloned_server,
            &clock,
            &cloned_replay,
            async |client, _clk, name| {
                let api: Api<ConfigMap> = Api::namespaced(client, "default");
                let _ = api.get(name).await;
            },
        )
        .expect("run_step clone")
    else {
        panic!("expected Paused");
    };
    cloned_replay = next_replay;

    assert_eq!(
        orig_server
            .get_object(&ObjectKey::namespaced(cm_gvr(), "default", "iso"))
            .unwrap()["data"]["v"],
        json!("initial")
    );
    assert_eq!(
        cloned_server
            .get_object(&ObjectKey::namespaced(cm_gvr(), "default", "iso"))
            .unwrap()["data"]["v"],
        json!("atomic")
    );
    assert!(orig_replay.pending_request.is_none());
    assert!(cloned_replay.pending_request.is_some());
    assert_eq!(
        orig_server
            .project_state_key(&rv_dom, &ctr_dom, &tr)
            .unwrap(),
        orig_server_key
    );
    assert_eq!(
        orig_replay
            .project_key(&rv_dom, &ctr_dom, &tr, &JsonBodyProjector, Clone::clone)
            .unwrap(),
        orig_replay_key
    );
}

// ---------------------------------------------------------------------------
// 13. End-to-end WriteLoop test: timestamp-only status rewrite
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct TimestampWriteLoopModel {
    server: InMemoryApiServer,
    clock: ManualClock,
    counters: CounterDomainTable,
}

impl EsrModel for TimestampWriteLoopModel {
    type Context = KubeHarness;
    type Step = ();
    type StateKey = cupeler_k8s_model::ServerStateKey;
    type Observable = String;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        let mut ctr = self.counters.clone();
        ctr.record_from_server(&self.server);
        // Project RV inside a single-object relative rank domain so a
        // timestamp-only rewrite closes the resting cycle rather than escaping
        // via monotonically growing raw RV numbers.
        let single_dom = {
            let mut d = RvDomainTable::new();
            let obj = self
                .server
                .get_object(&ObjectKey::namespaced(widget_gvr(), "default", "loop-w"))
                .unwrap();
            d.record(
                &widget_gvr(),
                obj["metadata"]["resourceVersion"].as_str().unwrap(),
            );
            d
        };
        self.server.project_state_key(
            &single_dom,
            &ctr,
            &TimeRelations::new(self.clock.unix_secs()),
        )
    }

    fn observable(&self) -> Self::Observable {
        "Ready=True".into()
    }

    fn enabled(&self) -> Vec<Self::Step> {
        vec![()]
    }

    fn edge_kind(_: &Self::Step) -> EdgeKind {
        // Use SystemTimer so the resting cycle is not flagged as a non-timer Livelock
        // before the Quietness (WriteLoop) check runs.
        EdgeKind::SystemTimer
    }

    fn apply(
        &mut self,
        harness: &mut Self::Context,
        _: &Self::Step,
    ) -> Result<StepOutcome, Inconclusive> {
        self.server.reset_step_ledger();
        // Rewrite status.conditions[0].lastTransitionTime with a fresh timestamp string
        // (same second with RFC3339 fractional seconds so raw JSON differs and RV bumps).
        let frac = if self.server.current_rv().is_multiple_of(2) {
            "2023-11-14T22:13:20.1Z"
        } else {
            "2023-11-14T22:13:20.2Z"
        };
        harness.run_atomic(
            &mut self.server,
            &self.clock,
            &frac,
            async |client, _clk, ts| {
                let api: Api<kube::api::DynamicObject> =
                    Api::namespaced_with(
                        client,
                        "default",
                        &kube::discovery::ApiResource::from_gvk(
                            &kube::core::GroupVersionKind::gvk("example.io", "v1", "Widget"),
                        ),
                    );
                let patch = json!({
                    "status": {
                        "conditions": [{
                            "type": "Ready",
                            "status": "True",
                            "lastTransitionTime": ts
                        }]
                    }
                });
                api.patch_status("loop-w", &PatchParams::default(), &Patch::Merge(&patch))
                    .await
                    .expect("status patch");
            },
        )?;
        // Drain the watch event emitted by the patch so the queue doesn't grow unboundedly.
        while self.server.pop_watch(&widget_gvr()).is_some() {}
        Ok(if self.server.mutated_server() {
            StepOutcome::mutated()
        } else {
            StepOutcome::no_op()
        })
    }

    fn prepare_clean_start(&self) -> Self {
        self.clone()
    }
}

#[test]
fn timestamp_only_status_rewrite_reports_write_loop() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    server.seed_object(
        ObjectKey::namespaced(widget_gvr(), "default", "loop-w"),
        json!({
            "status": {
                "conditions": [{
                    "type": "Ready",
                    "status": "True",
                    "lastTransitionTime": "2023-11-14T22:13:20.0Z"
                }]
            }
        }),
    );
    let model = TimestampWriteLoopModel {
        server,
        clock: ManualClock::new(1_700_000_000),
        counters: CounterDomainTable::new(),
    };
    let mut harness = KubeHarness::new("default");
    let report = explore_model_with_context(
        model,
        &mut harness,
        ExploreConfig {
            max_states: 16,
            oracle_max_steps: 8,
            check_bisimulation: false,
        },
    );
    match report.outcome {
        EsrOutcome::Violations(ref vs) => assert!(
            vs.iter()
                .any(|v| matches!(v, EsrViolation::WriteLoop { .. })),
            "expected EsrViolation::WriteLoop, got {vs:?}"
        ),
        other => panic!("expected EsrViolation::WriteLoop, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 14. Round 2 Review Regression Tests (Claude findings on bcaa2dd)
// ---------------------------------------------------------------------------

#[test]
fn round2_unconditional_update_and_post_rv_rejection() {
    let mut reg = registry_with_crds();
    let nostat_gvr = GvrSelector::new("example.io", "v1", "nostats");
    reg.register_crd(nostat_gvr.clone(), "NoStat", true, false, BTreeMap::new());
    let mut server = InMemoryApiServer::new(reg);
    let clock = ManualClock::new(1_700_000_000);

    // POST with non-empty metadata.resourceVersion -> 400.
    assert_eq!(
        server
            .handle_http(
                &req(
                    "POST",
                    "/apis/example.io/v1/namespaces/default/widgets",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "w-bad", "resourceVersion": "5"}})),
                ),
                &clock,
            )
            .status,
        400
    );

    // CRDs, Leases, PDBs reject PUT without resourceVersion (422) on main and /status.
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "w1");
    server.seed_object(w_key.clone(), json!({"spec": {"a": 1}}));
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/example.io/v1/namespaces/default/widgets/w1",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "w1"}, "spec": {"a": 2}})),
                ),
                &clock,
            )
            .status,
        422
    );
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/example.io/v1/namespaces/default/widgets/w1/status",
                    Some("application/json"),
                    Some(&json!({"status": {"phase": "Ready"}})),
                ),
                &clock,
            )
            .status,
        422
    );
    let lease_key = ObjectKey::namespaced(
        GvrSelector::new("coordination.k8s.io", "v1", "leases"),
        "default",
        "l1",
    );
    server.seed_object(lease_key, json!({"spec": {"holderIdentity": "a"}}));
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/coordination.k8s.io/v1/namespaces/default/leases/l1",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "l1"}, "spec": {"holderIdentity": "b"}})),
                ),
                &clock,
            )
            .status,
        422
    );
    let pdb_key = ObjectKey::namespaced(
        GvrSelector::new("policy", "v1", "poddisruptionbudgets"),
        "default",
        "p1",
    );
    server.seed_object(pdb_key, json!({"spec": {"minAvailable": 1}}));
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/policy/v1/namespaces/default/poddisruptionbudgets/p1",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "p1"}, "spec": {"minAvailable": 2}})),
                ),
                &clock,
            )
            .status,
        422
    );

    // Deployment, Service, ConfigMap, Secret allow unconditional PUT without RV (200).
    for (gvr, path, body) in [
        (
            deploy_gvr(),
            "/apis/apps/v1/namespaces/default/deployments/d1",
            json!({"metadata": {"name": "d1"}, "spec": {"replicas": 2}}),
        ),
        (
            svc_gvr(),
            "/api/v1/namespaces/default/services/s1",
            json!({"metadata": {"name": "s1"}, "spec": {"type": "ClusterIP"}}),
        ),
        (
            cm_gvr(),
            "/api/v1/namespaces/default/configmaps/c1",
            json!({"metadata": {"name": "c1"}, "data": {"k": "v"}}),
        ),
        (
            secret_gvr(),
            "/api/v1/namespaces/default/secrets/sec1",
            json!({"metadata": {"name": "sec1"}, "stringData": {"k": "v"}}),
        ),
    ] {
        let name = path.rsplit('/').next().unwrap();
        server.seed_object(ObjectKey::namespaced(gvr, "default", name), json!({}));
        assert_eq!(
            server
                .handle_http(
                    &req("PUT", path, Some("application/json"), Some(&body)),
                    &clock,
                )
                .status,
            200,
            "expected unconditional PUT 200 for {path}"
        );
    }

    // PUT on CRD WITH live resourceVersion succeeds via kube::Client too.
    let mut harness = KubeHarness::new("default");
    let w_rv = server.get_object(&w_key).unwrap()["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/example.io/v1/namespaces/default/widgets/w1",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "w1", "resourceVersion": w_rv}, "spec": {"a": 2}})),
                ),
                &clock,
            )
            .status,
        200
    );
    let _ = harness.run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
        let api: Api<kube::api::DynamicObject> = Api::namespaced_with(
            client,
            "default",
            &kube::discovery::ApiResource::from_gvk(&kube::core::GroupVersionKind::gvk(
                "example.io",
                "v1",
                "Widget",
            )),
        );
        let obj = kube::api::DynamicObject::new(
            "w1",
            &kube::discovery::ApiResource::from_gvk(&kube::core::GroupVersionKind::gvk(
                "example.io",
                "v1",
                "Widget",
            )),
        );
        assert!(
            api.replace("w1", &PostParams::default(), &obj)
                .await
                .is_err()
        );
    });
}

#[test]
fn round2_unmodeled_requests_latch_gaps_and_dry_run_never_mutates() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);
    let cm_key = ObjectKey::namespaced(cm_gvr(), "default", "cm1");
    server.seed_object(cm_key.clone(), json!({"data": {"a": "1"}}));
    server.reset_step_ledger();

    // 1. dryRun=All on PATCH, POST, DELETE must NOT mutate and must latch gap.
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/api/v1/namespaces/default/configmaps/cm1?dryRun=All",
                    &json!({"data": {"a": "dry"}}),
                ),
                &clock,
            )
            .status,
        500
    );
    assert!(!server.mutated_server());
    assert_eq!(server.get_object(&cm_key).unwrap()["data"]["a"], json!("1"));
    assert!(
        server
            .take_modeling_gap()
            .is_some_and(|g| g.0.contains("dryRun"))
    );

    assert_eq!(
        server
            .handle_http(
                &req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps?dryRun=All",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "cm-dry"}})),
                ),
                &clock,
            )
            .status,
        500
    );
    assert!(server.take_modeling_gap().is_some());

    assert_eq!(
        server
            .handle_http(
                &req(
                    "DELETE",
                    "/api/v1/namespaces/default/configmaps/cm1",
                    Some("application/json"),
                    Some(&json!({"dryRun": ["All"]})),
                ),
                &clock,
            )
            .status,
        500
    );
    assert!(server.get_object(&cm_key).is_some());
    assert!(
        server
            .take_modeling_gap()
            .is_some_and(|g| g.0.contains("dryRun"))
    );

    // 2. POST with metadata.generateName latches gap.
    assert_eq!(
        server
            .handle_http(
                &req(
                    "POST",
                    "/api/v1/namespaces/default/configmaps",
                    Some("application/json"),
                    Some(&json!({"metadata": {"generateName": "cm-"}})),
                ),
                &clock,
            )
            .status,
        500
    );
    assert!(
        server
            .take_modeling_gap()
            .is_some_and(|g| g.0.contains("generateName"))
    );

    // 3. DELETE collection latches gap.
    assert_eq!(
        server
            .handle_http(
                &req(
                    "DELETE",
                    "/api/v1/namespaces/default/configmaps",
                    None,
                    None
                ),
                &clock,
            )
            .status,
        500
    );
    assert!(server.get_object(&cm_key).is_some());
    assert!(
        server
            .take_modeling_gap()
            .is_some_and(|g| g.0.contains("delete_collection"))
    );

    // 4. resourceVersionMatch & strict fieldValidation latch gaps.
    assert_eq!(
        server
            .handle_http(
                &req(
                    "GET",
                    "/api/v1/configmaps?resourceVersionMatch=Exact",
                    None,
                    None
                ),
                &clock,
            )
            .status,
        500
    );
    assert!(server.take_modeling_gap().is_some());
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/api/v1/namespaces/default/configmaps/cm1?fieldValidation=Strict",
                    &json!({"data": {"a": "x"}}),
                ),
                &clock,
            )
            .status,
        500
    );
    assert!(server.take_modeling_gap().is_some());

    // 5. propagationPolicy Foreground / Orphan latch gaps; Background succeeds.
    for policy in ["Foreground", "Orphan"] {
        assert_eq!(
            server
                .handle_http(
                    &req(
                        "DELETE",
                        "/api/v1/namespaces/default/configmaps/cm1",
                        Some("application/json"),
                        Some(&json!({"propagationPolicy": policy})),
                    ),
                    &clock,
                )
                .status,
            500
        );
        assert!(server.get_object(&cm_key).is_some());
        assert!(
            server
                .take_modeling_gap()
                .is_some_and(|g| g.0.contains("propagationPolicy"))
        );
    }
    assert_eq!(
        server
            .handle_http(
                &req(
                    "DELETE",
                    "/api/v1/namespaces/default/configmaps/cm1",
                    Some("application/json"),
                    Some(&json!({"propagationPolicy": "Background"})),
                ),
                &clock,
            )
            .status,
        200
    );
    assert!(server.get_object(&cm_key).is_none());
}

#[test]
fn round2_ssa_conflicts_with_update_writers_before_first_apply_and_scale() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);

    // Scenario 1: POST with spec.x = 1, then non-forced SSA spec.x = 2 -> 409.
    assert_eq!(
        server
            .handle_http(
                &req(
                    "POST",
                    "/apis/example.io/v1/namespaces/default/widgets",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "u1"}, "spec": {"x": 1}})),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/u1?fieldManager=ctrl",
                    &json!({"spec": {"x": 2}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // Scenario 2: SSA spec.y = 1, user merge-patches spec.y = 9, non-forced SSA spec.y = 1 -> 409.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/u2?fieldManager=ctrl",
                    &json!({"spec": {"y": 1}}),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/example.io/v1/namespaces/default/widgets/u2",
                    &json!({"spec": {"y": 9}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/u2?fieldManager=ctrl",
                    &json!({"spec": {"y": 1}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // Scenario 3: SSA labels.mine, user patches labels.theirs, SSA omits labels -> keeps labels.theirs!
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/u3?fieldManager=ctrl",
                    &json!({"metadata": {"labels": {"mine": "1"}}, "spec": {"keep": true}}),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/example.io/v1/namespaces/default/widgets/u3",
                    &json!({"metadata": {"labels": {"theirs": "2"}}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/u3?fieldManager=ctrl",
                    &json!({"spec": {"keep": true}}),
                ),
                &clock,
            )
            .status,
        200
    );
    let u3_key = ObjectKey::namespaced(widget_gvr(), "default", "u3");
    let u3 = server.get_object(&u3_key).unwrap();
    assert!(u3["metadata"]["labels"].get("mine").is_none());
    assert_eq!(u3["metadata"]["labels"]["theirs"], json!("2"));

    // Scenario 4: seeded object (no managedFields) gets lazy before-first-apply -> non-forced SSA 409.
    let seed_key = ObjectKey::namespaced(widget_gvr(), "default", "seeded");
    server.seed_object(seed_key, json!({"spec": {"x": 10}}));
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/seeded?fieldManager=ctrl",
                    &json!({"spec": {"x": 20}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // Scenario 4b: partial merge-patch on a seeded object keeps untouched seeded fields owned by before-first-apply.
    let seed_partial_key = ObjectKey::namespaced(widget_gvr(), "default", "seeded-partial");
    server.seed_object(seed_partial_key, json!({"spec": {"x": 1}}));
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/example.io/v1/namespaces/default/widgets/seeded-partial",
                    &json!({"spec": {"y": 9}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/seeded-partial?fieldManager=ctrl",
                    &json!({"spec": {"x": 2}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // Scenario 5: /scale write conflicts with main SSA on spec.replicas.
    let d_key = ObjectKey::namespaced(deploy_gvr(), "default", "d-scale");
    server.seed_object(d_key, json!({"spec": {"replicas": 1}}));
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/apps/v1/namespaces/default/deployments/d-scale/scale?fieldManager=hpa",
                    &json!({"spec": {"replicas": 5}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/apps/v1/namespaces/default/deployments/d-scale?fieldManager=ctrl",
                    &json!({"spec": {"replicas": 1}}),
                ),
                &clock,
            )
            .status,
        409
    );
}

#[test]
fn round2_spawned_task_leak_is_rejected_and_isolated_from_next_state() {
    let mut harness = KubeHarness::new("default");
    let clock = ManualClock::new(1_700_000_000);
    let mut s1 = InMemoryApiServer::new(registry_with_crds());
    let mut s2 = InMemoryApiServer::new(registry_with_crds());
    let cm_key = ObjectKey::namespaced(cm_gvr(), "default", "leak");

    // run_atomic with fire-and-forget tokio::spawn must return Err(Inconclusive)
    // and never leak into s2.
    let res = harness.run_atomic(&mut s1, &clock, &(), async |client, _c, ()| {
        let api: Api<ConfigMap> = Api::namespaced(client, "default");
        let _handle = tokio::spawn(async move {
            let mut cm = ConfigMap::default();
            cm.metadata.name = Some("leak".into());
            let _ = api.create(&PostParams::default(), &cm).await;
        });
    });
    assert!(res.is_err(), "leaked task in run_atomic must fail closed");

    let s2_res = harness.run_atomic(&mut s2, &clock, &(), async |client, _c, ()| {
        let api: Api<ConfigMap> = Api::namespaced(client, "default");
        let _ = api.get_opt("other").await;
    });
    assert!(s2_res.is_ok());
    assert!(s2.get_object(&cm_key).is_none());
    assert!(!s2.mutated_server());

    // run_step with leaked tokio::spawn must also return Err(Inconclusive) and isolate s2.
    let replay = StepReplay::new(());
    let step_res = harness.run_step(&mut s1, &clock, &replay, async |client, _c, ()| {
        let api: Api<ConfigMap> = Api::namespaced(client, "default");
        let _handle = tokio::spawn(async move {
            let mut cm = ConfigMap::default();
            cm.metadata.name = Some("leak".into());
            let _ = api.create(&PostParams::default(), &cm).await;
        });
    });
    assert!(
        step_res.is_err(),
        "leaked task in run_step must fail closed"
    );
    assert!(s2.get_object(&cm_key).is_none());
}

#[test]
fn round2_managed_fields_only_apply_seed_counters_and_project_state_key_gap() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "mf");

    // 1. managedFields-only co-ownership apply must bump RV, emit watch, and record write.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/mf?fieldManager=mgr-a",
                    &json!({"spec": {"x": 1}}),
                ),
                &clock,
            )
            .status,
        201
    );
    let rv1 = server.get_object(&w_key).unwrap()["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = server.pop_watch(&widget_gvr());
    server.reset_step_ledger();

    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/mf?fieldManager=mgr-b",
                    &json!({"spec": {"x": 1}}),
                ),
                &clock,
            )
            .status,
        200
    );
    let rv2 = server.get_object(&w_key).unwrap()["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rv1, rv2, "managedFields-only apply must bump RV");
    assert!(server.mutated_server());
    assert!(server.pop_watch(&widget_gvr()).is_some());

    // Old rv1 now conflicts with 409.
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/example.io/v1/namespaces/default/widgets/mf",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "mf", "resourceVersion": rv1}, "spec": {"x": 2}})),
                ),
                &clock,
            )
            .status,
        409
    );

    // Repeating identical apply from mgr-b stays a no-op (only time would differ).
    server.reset_step_ledger();
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/mf?fieldManager=mgr-b",
                    &json!({"spec": {"x": 1}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert!(!server.mutated_server());

    // 2. seed_object raises self.rv and self.next_uid to prevent duplicates.
    let mut seeded = InMemoryApiServer::new(registry_with_crds());
    let k1 = ObjectKey::namespaced(cm_gvr(), "default", "s1");
    let k2 = ObjectKey::namespaced(cm_gvr(), "default", "s2");
    seeded.seed_object(
        k1.clone(),
        json!({"metadata": {"resourceVersion": "3", "uid": "uid-5"}, "data": {"a": "1"}}),
    );
    seeded.seed_object(k2.clone(), json!({"data": {"a": "2"}}));
    assert_eq!(
        seeded.get_object(&k2).unwrap()["metadata"]["resourceVersion"],
        json!("4")
    );
    assert_eq!(
        seeded.get_object(&k2).unwrap()["metadata"]["uid"],
        json!("uid-6")
    );
    let _ = seeded.handle_http(
        &merge_req(
            "/api/v1/namespaces/default/configmaps/s1",
            &json!({"data": {"a": "changed"}}),
        ),
        &clock,
    );
    assert_eq!(
        seeded.get_object(&k1).unwrap()["metadata"]["resourceVersion"],
        json!("5")
    );
    assert_eq!(
        seeded
            .handle_http(
                &req(
                    "PUT",
                    "/api/v1/namespaces/default/configmaps/s1",
                    Some("application/json"),
                    Some(&json!({"metadata": {"name": "s1", "resourceVersion": "3"}, "data": {"a": "stale"}})),
                ),
                &clock,
            )
            .status,
        409
    );

    // 3. project_state_key returns Err(Inconclusive) when a gap is latched directly via handle_http.
    let mut gap_server = InMemoryApiServer::new(registry_with_crds());
    let _ = gap_server.handle_http(
        &ssa_req(
            "/apis/example.io/v1/namespaces/default/widgets/g1?fieldManager=m",
            &json!({"spec": {"unknownList": [1, 2]}}),
        ),
        &clock,
    );
    let err = gap_server
        .project_state_key(
            &RvDomainTable::new(),
            &CounterDomainTable::new(),
            &TimeRelations::new(1_700_000_000),
        )
        .expect_err("latched gap must fail project_state_key");
    assert!(err.0.contains("unknown SSA list topology"));

    // End-to-end: an EsrModel calling handle_http directly yields Inconclusive(ModelError).
    #[derive(Clone)]
    struct DirectHttpGapModel {
        server: InMemoryApiServer,
        done: bool,
    }
    impl EsrModel for DirectHttpGapModel {
        type Context = ();
        type Step = ();
        type StateKey = cupeler_k8s_model::ServerStateKey;
        type Observable = bool;

        fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
            self.server.project_state_key(
                &RvDomainTable::new(),
                &CounterDomainTable::new(),
                &TimeRelations::new(1_700_000_000),
            )
        }
        fn observable(&self) -> Self::Observable {
            self.done
        }
        fn enabled(&self) -> Vec<Self::Step> {
            if self.done { Vec::new() } else { vec![()] }
        }
        fn edge_kind(_: &Self::Step) -> EdgeKind {
            EdgeKind::User
        }
        fn apply(&mut self, (): &mut (), _: &Self::Step) -> Result<StepOutcome, Inconclusive> {
            let clk = ManualClock::new(1_700_000_000);
            let _ = self.server.handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/g2?fieldManager=m",
                    &json!({"spec": {"unknownList": [1, 2]}}),
                ),
                &clk,
            );
            self.done = true;
            Ok(StepOutcome::no_op())
        }
        fn prepare_clean_start(&self) -> Self {
            self.clone()
        }
    }
    let report = cupeler_esr::explore_model(
        DirectHttpGapModel {
            server: InMemoryApiServer::new(registry_with_crds()),
            done: false,
        },
        ExploreConfig {
            max_states: 16,
            oracle_max_steps: 8,
            check_bisimulation: false,
        },
    );
    assert!(matches!(
        report.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::ModelError(_),
            ..
        }
    ));
}

#[test]
fn round2_nonblocking_improvements_and_mutant_killers() {
    let mut reg = registry_with_crds();
    let nostat_gvr = GvrSelector::new("example.io", "v1", "nostats");
    reg.register_crd(nostat_gvr.clone(), "NoStat", true, false, BTreeMap::new());
    let mut server = InMemoryApiServer::new(reg);
    let clock = ManualClock::new(1_700_000_000);

    // 1. Service loadBalancerSourceRanges is Atomic (force=true replaces list).
    let svc_key = ObjectKey::namespaced(svc_gvr(), "default", "lb");
    server.handle_http(
        &ssa_req(
            "/api/v1/namespaces/default/services/lb?fieldManager=a",
            &json!({"spec": {"loadBalancerSourceRanges": ["10.0.0.0/8"]}}),
        ),
        &clock,
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/api/v1/namespaces/default/services/lb?fieldManager=b",
                    &json!({"spec": {"loadBalancerSourceRanges": ["192.168.0.0/16"]}}),
                ),
                &clock,
            )
            .status,
        409
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/api/v1/namespaces/default/services/lb?fieldManager=b&force=true",
                    &json!({"spec": {"loadBalancerSourceRanges": ["192.168.0.0/16"]}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server.get_object(&svc_key).unwrap()["spec"]["loadBalancerSourceRanges"],
        json!(["192.168.0.0/16"])
    );

    // 2. Generation strategies: CRD w/o /status, PDB SpecOnly, and spec edit while deleting.
    let ns_key = ObjectKey::namespaced(nostat_gvr, "default", "n1");
    server.seed_object(ns_key.clone(), json!({"data": {"a": "1"}}));
    server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/nostats/n1",
            &json!({"data": {"a": "2"}}),
        ),
        &clock,
    );
    assert_eq!(
        server.get_object(&ns_key).unwrap()["metadata"]["generation"],
        json!(2)
    );

    let pdb_key = ObjectKey::namespaced(
        GvrSelector::new("policy", "v1", "poddisruptionbudgets"),
        "default",
        "pdb1",
    );
    server.seed_object(pdb_key.clone(), json!({"spec": {"minAvailable": 1}}));
    server.handle_http(
        &merge_req(
            "/apis/policy/v1/namespaces/default/poddisruptionbudgets/pdb1",
            &json!({"spec": {"minAvailable": 2}}),
        ),
        &clock,
    );
    assert_eq!(
        server.get_object(&pdb_key).unwrap()["metadata"]["generation"],
        json!(2)
    );

    let del_key = ObjectKey::namespaced(widget_gvr(), "default", "del-gen");
    server.seed_object(
        del_key.clone(),
        json!({"metadata": {"finalizers": ["x/f"]}, "spec": {"v": 1}}),
    );
    server.handle_http(
        &req(
            "DELETE",
            "/apis/example.io/v1/namespaces/default/widgets/del-gen",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(
        server.get_object(&del_key).unwrap()["metadata"]["generation"],
        json!(2)
    );
    server.handle_http(
        &merge_req(
            "/apis/example.io/v1/namespaces/default/widgets/del-gen",
            &json!({"spec": {"v": 2}}),
        ),
        &clock,
    );
    assert_eq!(
        server.get_object(&del_key).unwrap()["metadata"]["generation"],
        json!(3)
    );

    // 3. Merge-patch setting metadata.deletionTimestamp is stripped; JSON-patch stale RV -> 409.
    let cm_key = ObjectKey::namespaced(cm_gvr(), "default", "c-meta");
    server.seed_object(cm_key.clone(), json!({"data": {"k": "v"}}));
    server.handle_http(
        &merge_req(
            "/api/v1/namespaces/default/configmaps/c-meta",
            &json!({"metadata": {"deletionTimestamp": "2024-01-01T00:00:00Z"}}),
        ),
        &clock,
    );
    assert!(
        server.get_object(&cm_key).unwrap()["metadata"]
            .get("deletionTimestamp")
            .is_none()
    );
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/api/v1/namespaces/default/configmaps/c-meta",
                    &json!([{"op": "replace", "path": "/metadata/resourceVersion", "value": "999"}]),
                ),
                &clock,
            )
            .status,
        409
    );

    // 4. PUT/PATCH UID mismatch -> 409.
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/api/v1/namespaces/default/configmaps/c-meta",
                    &json!({"metadata": {"uid": "wrong-uid"}, "data": {"k": "v2"}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // 5. SSA create requires BOTH patch and create RBAC verbs.
    server.set_rbac_policy(Some(Arc::new(|r| r.verb == "patch")));
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rbac-new?fieldManager=m",
                    &json!({"spec": {"v": 1}}),
                ),
                &clock,
            )
            .status,
        403
    );
    server.set_rbac_policy(Some(Arc::new(|r| {
        matches!(r.verb.as_str(), "patch" | "create")
    })));
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rbac-new?fieldManager=m",
                    &json!({"spec": {"v": 1}}),
                ),
                &clock,
            )
            .status,
        201
    );
    server.set_rbac_policy(None);

    // 6. created_or_deleted_objects() stays true even when create+delete cancel out.
    server.reset_step_ledger();
    assert!(!server.created_or_deleted_objects());
    server.handle_http(
        &req(
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some("application/json"),
            Some(&json!({"metadata": {"name": "ephemeral"}})),
        ),
        &clock,
    );
    server.handle_http(
        &req(
            "DELETE",
            "/api/v1/namespaces/default/configmaps/ephemeral",
            None,
            None,
        ),
        &clock,
    );
    assert!(server.created_or_deleted_objects());

    // 7. inject_write_fault skips GET and fires on subsequent PATCH (committing write).
    server.inject_write_fault(ApiFault::ServerError500, false, Some(1));
    assert_eq!(
        server
            .handle_http(
                &req(
                    "GET",
                    "/api/v1/namespaces/default/configmaps/c-meta",
                    None,
                    None
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/api/v1/namespaces/default/configmaps/c-meta",
                    &json!({"data": {"k": "committed"}}),
                ),
                &clock,
            )
            .status,
        500
    );
    assert_eq!(
        server.get_object(&cm_key).unwrap()["data"]["k"],
        json!("committed")
    );

    // 8. TimeRelations::with_age_threshold distinguishes waiting vs expired age states.
    let mut s_old = InMemoryApiServer::new(registry_with_crds());
    let mut s_new = InMemoryApiServer::new(registry_with_crds());
    let k = ObjectKey::namespaced(widget_gvr(), "default", "ttl");
    s_old.seed_object(
        k.clone(),
        json!({"metadata": {"creationTimestamp": "1970-01-01T00:00:10Z"}, "spec": {"x": 1}}),
    );
    s_new.seed_object(
        k,
        json!({"metadata": {"creationTimestamp": "1970-01-01T00:01:20Z"}, "spec": {"x": 1}}),
    );
    let tr = TimeRelations::new(100).with_age_threshold("/metadata/creationTimestamp", 30);
    assert_ne!(
        s_old
            .project_state_key(&RvDomainTable::new(), &CounterDomainTable::new(), &tr)
            .unwrap(),
        s_new
            .project_state_key(&RvDomainTable::new(), &CounterDomainTable::new(), &tr)
            .unwrap()
    );

    // 9. Differing specs yield different ServerStateKeys; RvDomainTable::record_from_server records live RVs.
    let mut sa = InMemoryApiServer::new(registry_with_crds());
    let mut sb = InMemoryApiServer::new(registry_with_crds());
    let wk = ObjectKey::namespaced(widget_gvr(), "default", "diff");
    sa.seed_object(wk.clone(), json!({"spec": {"v": 1}}));
    sb.seed_object(wk, json!({"spec": {"v": 2}}));
    let mut rv_dom = RvDomainTable::new();
    rv_dom.record_from_server(&sa);
    assert!(rv_dom.rank(&widget_gvr(), Some("1")).unwrap() >= 1);
    assert_ne!(
        sa.project_state_key(
            &RvDomainTable::new(),
            &CounterDomainTable::new(),
            &TimeRelations::new(100)
        )
        .unwrap(),
        sb.project_state_key(
            &RvDomainTable::new(),
            &CounterDomainTable::new(),
            &TimeRelations::new(100)
        )
        .unwrap()
    );
}

// ---------------------------------------------------------------------------
// 10. Round 3 regressions: Update managedFields, per-element list diffs,
//     whole-object before-first-apply, and port protocol defaulting / gaps
// ---------------------------------------------------------------------------

#[test]
fn round3_get_modify_replace_and_managed_fields_starting_point() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "rmw-w");

    // 1. ctl applies spec.y = 1.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rmw-w?fieldManager=ctl",
                    &json!({"spec": {"y": 1}}),
                ),
                &clock,
            )
            .status,
        201
    );

    // 2. user does GET -> no-op PUT (same managedFields): must NOT bump RV.
    let get_resp = server.handle_http(
        &req(
            "GET",
            "/apis/example.io/v1/namespaces/default/widgets/rmw-w",
            None,
            None,
        ),
        &clock,
    );
    assert_eq!(get_resp.status, 200);
    let got: Value = parse_body(&get_resp.body);
    let rv_before_noop = got["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();
    let noop_put = server.handle_http(
        &req(
            "PUT",
            "/apis/example.io/v1/namespaces/default/widgets/rmw-w?fieldManager=user",
            Some("application/json"),
            Some(&got),
        ),
        &clock,
    );
    assert_eq!(noop_put.status, 200);
    assert_eq!(
        parse_body(&noop_put.body)["metadata"]["resourceVersion"],
        json!(rv_before_noop)
    );

    // 3. user does GET -> sets spec.y = 9 -> PUT (with live managedFields still listing only ctl).
    let mut modified = got.clone();
    modified["spec"]["y"] = json!(9);
    let put_resp = server.handle_http(
        &req(
            "PUT",
            "/apis/example.io/v1/namespaces/default/widgets/rmw-w?fieldManager=user",
            Some("application/json"),
            Some(&modified),
        ),
        &clock,
    );
    assert_eq!(put_resp.status, 200);

    // 4. Non-forced ctl SSA spec.y = 1 must return 409 Conflict.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rmw-w?fieldManager=ctl",
                    &json!({"spec": {"y": 1}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // 5. ctl SSA omitting spec.y must preserve user's spec.y = 9.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rmw-w?fieldManager=ctl",
                    &json!({"spec": {"z": 2}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(server.get_object(&w_key).unwrap()["spec"]["y"], json!(9));
    assert_eq!(server.get_object(&w_key).unwrap()["spec"]["z"], json!(2));

    // 6. PUT with undecodable managedFields falls back to live and still tracks delta.
    let mut bad_mf = server.get_object(&w_key).unwrap().clone();
    bad_mf["metadata"]["managedFields"] = json!([{"bad": 1}]);
    bad_mf["spec"]["z"] = json!(99);
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/example.io/v1/namespaces/default/widgets/rmw-w?fieldManager=user",
                    Some("application/json"),
                    Some(&bad_mf),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rmw-w?fieldManager=ctl",
                    &json!({"spec": {"z": 2}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // 7. merge-patch carrying managedFields AND modifying spec.y tracks spec.y.
    let mp_key = ObjectKey::namespaced(widget_gvr(), "default", "mp-mf-w");
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/mp-mf-w?fieldManager=ctl",
                    &json!({"spec": {"y": 1}}),
                ),
                &clock,
            )
            .status,
        201
    );
    let mp_live_mf = server.get_object(&mp_key).unwrap()["metadata"]["managedFields"].clone();
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/example.io/v1/namespaces/default/widgets/mp-mf-w?fieldManager=user",
                    &json!({"metadata": {"managedFields": mp_live_mf}, "spec": {"y": 7}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/mp-mf-w?fieldManager=ctl",
                    &json!({"spec": {"y": 1}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // 8. json-patch touching managedFields AND modifying spec.y tracks spec.y.
    let jp_key = ObjectKey::namespaced(widget_gvr(), "default", "jp-mf-w");
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/jp-mf-w?fieldManager=ctl",
                    &json!({"spec": {"y": 1}}),
                ),
                &clock,
            )
            .status,
        201
    );
    let jp_live_mf = server.get_object(&jp_key).unwrap()["metadata"]["managedFields"].clone();
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/example.io/v1/namespaces/default/widgets/jp-mf-w?fieldManager=user",
                    &json!([
                        {"op": "replace", "path": "/metadata/managedFields", "value": jp_live_mf},
                        {"op": "replace", "path": "/spec/y", "value": 8}
                    ]),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/jp-mf-w?fieldManager=ctl",
                    &json!({"spec": {"y": 1}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // 9. PUT with managedFields: [{}] resets managers to empty.
    let mut reset_obj = server.get_object(&w_key).unwrap().clone();
    reset_obj["metadata"]["managedFields"] = json!([{}]);
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/example.io/v1/namespaces/default/widgets/rmw-w?fieldManager=user",
                    Some("application/json"),
                    Some(&reset_obj),
                ),
                &clock,
            )
            .status,
        200
    );
    assert!(
        server.get_object(&w_key).unwrap()["metadata"]
            .get("managedFields")
            .is_none()
    );
}

#[test]
fn round3_per_element_list_update_ownership_diffing() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);

    // 1. Conditions (MapByKeys(["type"])): adding Other does not steal Ready.
    let dep_key = ObjectKey::namespaced(deploy_gvr(), "default", "cond-dep");
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/apps/v1/namespaces/default/deployments/cond-dep?fieldManager=ctl",
                    &json!({
                        "spec": {
                            "replicas": 1,
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "x", "image": "app:v1"},
                                        {"name": "y", "image": "helper:v1"}
                                    ]
                                }
                            }
                        }
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/apps/v1/namespaces/default/deployments/cond-dep/status?fieldManager=ctl",
                    &json!({"status": {"conditions": [{"type": "Ready", "status": "True"}]}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/apps/v1/namespaces/default/deployments/cond-dep/status?fieldManager=other",
                    &json!({
                        "status": {
                            "conditions": [
                                {"type": "Ready", "status": "True"},
                                {"type": "Other", "status": "False"}
                            ]
                        }
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/apps/v1/namespaces/default/deployments/cond-dep/status?fieldManager=ctl",
                    &json!({"status": {"conditions": [{"type": "Ready", "status": "False"}]}}),
                ),
                &clock,
            )
            .status,
        200
    );
    let conds = server.get_object(&dep_key).unwrap()["status"]["conditions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(conds.len(), 2);
    assert!(
        conds
            .iter()
            .any(|c| c["type"] == "Ready" && c["status"] == "False")
    );
    assert!(
        conds
            .iter()
            .any(|c| c["type"] == "Other" && c["status"] == "False")
    );

    // 2. Containers (MapByKeys(["name"])): PUT adding sidecar does not steal container x.
    let mut dep_obj = server.get_object(&dep_key).unwrap().clone();
    dep_obj["spec"]["template"]["spec"]["containers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "sidecar", "image": "sc:v1"}));
    assert_eq!(
        server
            .handle_http(
                &req(
                    "PUT",
                    "/apis/apps/v1/namespaces/default/deployments/cond-dep?fieldManager=injector",
                    Some("application/json"),
                    Some(&dep_obj),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/apps/v1/namespaces/default/deployments/cond-dep?fieldManager=ctl",
                    &json!({
                        "spec": {
                            "replicas": 1,
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "x", "image": "app:v2"},
                                        {"name": "y", "image": "helper:v1"}
                                    ]
                                }
                            }
                        }
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    let containers = server.get_object(&dep_key).unwrap()["spec"]["template"]["spec"]["containers"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(containers.len(), 3);
    assert!(
        containers
            .iter()
            .any(|c| c["name"] == "x" && c["image"] == "app:v2")
    );
    assert!(containers.iter().any(|c| c["name"] == "sidecar"));

    // 3. Scale after SSA (!managed.is_empty()) tracks spec.replicas and conflicts with main SSA.
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/apps/v1/namespaces/default/deployments/cond-dep/scale?fieldManager=hpa",
                    &json!({"spec": {"replicas": 5}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/apps/v1/namespaces/default/deployments/cond-dep?fieldManager=ctl",
                    &json!({"spec": {"replicas": 1}}),
                ),
                &clock,
            )
            .status,
        409
    );

    // 4. Finalizers (Set): JSON-patch adding y.io/user lets ctl remove x.io/ctl cleanly.
    let f_key = ObjectKey::namespaced(widget_gvr(), "default", "fin-w");
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/fin-w?fieldManager=ctl",
                    &json!({"metadata": {"finalizers": ["x.io/ctl"]}, "spec": {"keep": 1}}),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/example.io/v1/namespaces/default/widgets/fin-w?fieldManager=user",
                    &json!([{"op": "add", "path": "/metadata/finalizers/-", "value": "y.io/user"}]),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/fin-w?fieldManager=ctl",
                    &json!({"spec": {"keep": 1}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server.get_object(&f_key).unwrap()["metadata"]["finalizers"],
        json!(["y.io/user"])
    );

    // 5. Stale owner on removed MapByKeys item is cleared so manager B can own and update e2.
    let s_key = ObjectKey::namespaced(widget_gvr(), "default", "stale-list");
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/stale-list?fieldManager=mgr-a",
                    &json!({
                        "spec": {
                            "mapEntries": [
                                {"name": "e1", "val": "v1"},
                                {"name": "e2", "val": "v2"}
                            ]
                        }
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/example.io/v1/namespaces/default/widgets/stale-list?fieldManager=user",
                    &json!({"spec": {"mapEntries": [{"name": "e1", "val": "v1"}]}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/stale-list?fieldManager=mgr-b",
                    &json!({"spec": {"mapEntries": [{"name": "e2", "val": "b1"}]}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/stale-list?fieldManager=mgr-b",
                    &json!({"spec": {"mapEntries": [{"name": "e2", "val": "b2"}]}}),
                ),
                &clock,
            )
            .status,
        200
    );
    let entries = server.get_object(&s_key).unwrap()["spec"]["mapEntries"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        entries
            .iter()
            .any(|e| e["name"] == "e2" && e["val"] == "b2")
    );

    // 6. Partial item edit of only non-key field `val`: omitting the list drops the sole
    // item while `user` still owns a nested field, leaving `null` and failing CRD validation
    // with 422 Invalid (matching kube-apiserver v1.34.3).
    let p_key = ObjectKey::namespaced(widget_gvr(), "default", "partial-elem");
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/partial-elem?fieldManager=mgr-a",
                    &json!({
                        "spec": {
                            "keep": true,
                            "mapEntries": [{"name": "e1", "val": "v1", "extra": "drop-me"}]
                        }
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/example.io/v1/namespaces/default/widgets/partial-elem?fieldManager=user",
                    &json!({
                        "spec": {
                            "mapEntries": [{"name": "e1", "val": "v2", "extra": "drop-me"}]
                        }
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/partial-elem?fieldManager=mgr-a",
                    &json!({"spec": {"keep": true}}),
                ),
                &clock,
            )
            .status,
        422
    );
    assert_eq!(
        server.get_object(&p_key).unwrap()["spec"]["mapEntries"],
        json!([{"name": "e1", "val": "v2", "extra": "drop-me"}])
    );
}

#[test]
fn round3_seeded_object_before_first_apply_whole_object_scope() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "bfa-scope");
    server.seed_object(
        w_key.clone(),
        json!({"spec": {"x": 1}, "status": {"phase": "Old"}}),
    );

    // First apply on main adds a finalizer (managedFields becomes non-empty).
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/bfa-scope?fieldManager=ctl",
                    &json!({"metadata": {"finalizers": ["example.io/fin"]}}),
                ),
                &clock,
            )
            .status,
        200
    );

    // Subsequent non-forced apply on /status must NOT synthesize another
    // before-first-apply; status.phase is unowned and succeeds with 200.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/apis/example.io/v1/namespaces/default/widgets/bfa-scope/status?fieldManager=ctl",
                    &json!({"status": {"phase": "New"}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server.get_object(&w_key).unwrap()["status"]["phase"],
        json!("New")
    );
}

#[test]
fn round3_service_port_protocol_default_and_live_missing_map_key_gap() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);

    // 1. POST Service omitting protocol defaults to "TCP", so SSA updates in place (no duplicate).
    let svc_key = ObjectKey::namespaced(svc_gvr(), "default", "port-svc");
    assert_eq!(
        server
            .handle_http(
                &req(
                    "POST",
                    "/api/v1/namespaces/default/services",
                    Some("application/json"),
                    Some(&json!({
                        "metadata": {"name": "port-svc"},
                        "spec": {"ports": [{"port": 80, "targetPort": 1}]}
                    })),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server.get_object(&svc_key).unwrap()["spec"]["ports"][0]["protocol"],
        json!("TCP")
    );
    // Non-forced SSA conflicts with POST creator on targetPort (same port=80, protocol=TCP key).
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/api/v1/namespaces/default/services/port-svc?fieldManager=ctl",
                    &json!({"spec": {"ports": [{"port": 80, "protocol": "TCP", "targetPort": 2}]}}),
                ),
                &clock,
            )
            .status,
        409
    );
    // Forced SSA updates the single port-80 entry in place without duplicating.
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    "/api/v1/namespaces/default/services/port-svc?fieldManager=ctl&force=true",
                    &json!({"spec": {"ports": [{"port": 80, "protocol": "TCP", "targetPort": 2}]}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server.get_object(&svc_key).unwrap()["spec"]["ports"],
        json!([{"port": 80, "protocol": "TCP", "targetPort": 2}])
    );

    // 2. Deployment container port omits protocol -> defaults to "TCP".
    let dep_key = ObjectKey::namespaced(deploy_gvr(), "default", "port-dep");
    assert_eq!(
        server
            .handle_http(
                &req(
                    "POST",
                    "/apis/apps/v1/namespaces/default/deployments",
                    Some("application/json"),
                    Some(&json!({
                        "metadata": {"name": "port-dep"},
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {"name": "web", "image": "nginx:1", "ports": [{"containerPort": 8080}]}
                                    ]
                                }
                            }
                        }
                    })),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server.get_object(&dep_key).unwrap()["spec"]["template"]["spec"]["containers"][0]["ports"]
            [0]["protocol"],
        json!("TCP")
    );

    // 3. Live CRD MapByKeys element missing merge key latches Inconclusive with zero mutation.
    let mut s_crd = InMemoryApiServer::new(registry_with_crds());
    let wk = ObjectKey::namespaced(widget_gvr(), "default", "bad-live");
    assert_eq!(
        s_crd
            .handle_http(
                &req(
                    "POST",
                    "/apis/example.io/v1/namespaces/default/widgets",
                    Some("application/json"),
                    Some(&json!({
                        "metadata": {"name": "bad-live"},
                        "spec": {"mapEntries": [{"val": "missing-name"}]}
                    })),
                ),
                &clock,
            )
            .status,
        201
    );
    let before_crd = s_crd.get_object(&wk).unwrap().clone();
    let gap_resp = s_crd.handle_http(
        &ssa_req(
            "/apis/example.io/v1/namespaces/default/widgets/bad-live?fieldManager=ctl&force=true",
            &json!({"spec": {"mapEntries": [{"name": "e1", "val": "v1"}]}}),
        ),
        &clock,
    );
    assert_eq!(gap_resp.status, 500);
    assert!(s_crd.take_modeling_gap().is_some());
    assert_eq!(s_crd.get_object(&wk).unwrap(), &before_crd);

    // 4. Raw seeded Service missing protocol in live storage latches Inconclusive with zero mutation.
    let mut s_raw = InMemoryApiServer::new(registry_with_crds());
    let sk = ObjectKey::namespaced(svc_gvr(), "default", "raw-svc");
    s_raw.seed_object(
        sk.clone(),
        json!({"spec": {"ports": [{"port": 80, "targetPort": 1}]}}),
    );
    let before_svc = s_raw.get_object(&sk).unwrap().clone();
    let raw_gap = s_raw.handle_http(
        &ssa_req(
            "/api/v1/namespaces/default/services/raw-svc?fieldManager=ctl&force=true",
            &json!({"spec": {"ports": [{"port": 80, "protocol": "TCP", "targetPort": 2}]}}),
        ),
        &clock,
    );
    assert_eq!(raw_gap.status, 500);
    assert!(s_raw.take_modeling_gap().is_some());
    assert_eq!(s_raw.get_object(&sk).unwrap(), &before_svc);
}

#[test]
fn round4_scale_json_patch_cas_crd_json_patch_rv_removal_and_malformed_delete() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);

    // 1. Stale JSON-Patch on /scale (RV and UID) returns 409 without mutating replicas.
    let dep_key = ObjectKey::namespaced(deploy_gvr(), "default", "scale-jp");
    server.seed_object(dep_key.clone(), json!({"spec": {"replicas": 2}}));
    let dep_rv = server.get_object(&dep_key).unwrap()["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/apps/v1/namespaces/default/deployments/scale-jp/scale",
                    &json!([
                        {"op": "replace", "path": "/metadata/resourceVersion", "value": "999"},
                        {"op": "replace", "path": "/spec/replicas", "value": 7}
                    ]),
                ),
                &clock,
            )
            .status,
        409
    );
    assert_eq!(
        server.get_object(&dep_key).unwrap()["spec"]["replicas"],
        json!(2)
    );
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/apps/v1/namespaces/default/deployments/scale-jp/scale",
                    &json!([
                        {"op": "replace", "path": "/metadata/uid", "value": "wrong-uid"},
                        {"op": "replace", "path": "/spec/replicas", "value": 7}
                    ]),
                ),
                &clock,
            )
            .status,
        409
    );
    assert_eq!(
        server.get_object(&dep_key).unwrap()["spec"]["replicas"],
        json!(2)
    );
    // Matching RV JSON-Patch on /scale succeeds.
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/apps/v1/namespaces/default/deployments/scale-jp/scale",
                    &json!([
                        {"op": "replace", "path": "/metadata/resourceVersion", "value": dep_rv},
                        {"op": "replace", "path": "/spec/replicas", "value": 7}
                    ]),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server.get_object(&dep_key).unwrap()["spec"]["replicas"],
        json!(7)
    );

    // 2. JSON-Patch removing or clearing RV on a CRD (allow_unconditional_update == false) -> 422.
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "rv-rem-w");
    server.seed_object(w_key.clone(), json!({"spec": {"x": 1}}));
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rv-rem-w",
                    &json!([
                        {"op": "remove", "path": "/metadata/resourceVersion"},
                        {"op": "replace", "path": "/spec/x", "value": 2}
                    ]),
                ),
                &clock,
            )
            .status,
        422
    );
    assert_eq!(server.get_object(&w_key).unwrap()["spec"]["x"], json!(1));
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rv-rem-w",
                    &json!([
                        {"op": "replace", "path": "/metadata/resourceVersion", "value": ""},
                        {"op": "replace", "path": "/spec/x", "value": 2}
                    ]),
                ),
                &clock,
            )
            .status,
        422
    );
    assert_eq!(server.get_object(&w_key).unwrap()["spec"]["x"], json!(1));
    // Merge-patch explicitly nulling RV on CRD also returns 422.
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rv-rem-w",
                    &json!({"metadata": {"resourceVersion": null}, "spec": {"x": 2}}),
                ),
                &clock,
            )
            .status,
        422
    );
    assert_eq!(server.get_object(&w_key).unwrap()["spec"]["x"], json!(1));

    // Non-string RV / UID return 422.
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rv-rem-w",
                    &json!([{"op": "replace", "path": "/metadata/resourceVersion", "value": 123}]),
                ),
                &clock,
            )
            .status,
        422
    );
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/apis/example.io/v1/namespaces/default/widgets/rv-rem-w",
                    &json!([{"op": "replace", "path": "/metadata/uid", "value": 123}]),
                ),
                &clock,
            )
            .status,
        422
    );

    // ConfigMap (allow_unconditional_update == true) permits removing RV via JSON-Patch.
    let cm_key = ObjectKey::namespaced(cm_gvr(), "default", "rv-rem-cm");
    server.seed_object(cm_key.clone(), json!({"data": {"a": "1"}}));
    assert_eq!(
        server
            .handle_http(
                &json_patch_req(
                    "/api/v1/namespaces/default/configmaps/rv-rem-cm",
                    &json!([
                        {"op": "remove", "path": "/metadata/resourceVersion"},
                        {"op": "replace", "path": "/data/a", "value": "2"}
                    ]),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(server.get_object(&cm_key).unwrap()["data"]["a"], json!("2"));

    // 3. Malformed or non-object DeleteOptions JSON body returns 400 and preserves the object.
    server.reset_step_ledger();
    let before_cm = server.get_object(&cm_key).unwrap().clone();
    let bad_json_del = server.handle_http(
        &CapturedRequest {
            method: "DELETE".into(),
            uri: "/api/v1/namespaces/default/configmaps/rv-rem-cm".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: b"{not-valid-json".to_vec(),
        },
        &clock,
    );
    assert_eq!(bad_json_del.status, 400);
    assert_eq!(server.get_object(&cm_key).unwrap(), &before_cm);
    assert!(!server.mutated_server());

    let non_obj_del = server.handle_http(
        &CapturedRequest {
            method: "DELETE".into(),
            uri: "/api/v1/namespaces/default/configmaps/rv-rem-cm".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: b"[1, 2]".to_vec(),
        },
        &clock,
    );
    assert_eq!(non_obj_del.status, 400);
    assert_eq!(server.get_object(&cm_key).unwrap(), &before_cm);
    assert!(!server.mutated_server());
}

#[test]
fn ssa_map_by_keys_drops_omitted_item_unless_other_manager_owns_key_fields() {
    let mut reg = ResourceRegistry::with_default_builtins();
    let item_gvr = GvrSelector::new("example.org", "v1", "items");
    let mut lists = BTreeMap::new();
    lists.insert(
        "/spec/entries".into(),
        ListTopology::MapByKeys(vec!["name".into()]),
    );
    reg.register_crd(item_gvr.clone(), "Item", true, true, lists);

    let mut server = InMemoryApiServer::new(reg);
    let clock = ManualClock::new(100);
    let key = ObjectKey::namespaced(item_gvr, "default", "m1");

    // 1. Manager A applies entries e0 and e2{v:2}.
    let resp = server.handle_http(
        &CapturedRequest {
            method: "PATCH".into(),
            uri: "/apis/example.org/v1/namespaces/default/items/m1?fieldManager=mgr-a".into(),
            headers: vec![("content-type".into(), "application/apply-patch+yaml".into())],
            body: serde_json::to_vec(&json!({
                "apiVersion": "example.org/v1",
                "kind": "Item",
                "metadata": {"name": "m1"},
                "spec": {
                    "entries": [
                        {"name": "e0", "v": 1},
                        {"name": "e2", "v": 2}
                    ]
                }
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(resp.status, 201, "initial apply: {:?}", resp.body);

    // 2. Manager u2 updates e2 by adding non-key field w:1.
    let resp = server.handle_http(
        &CapturedRequest {
            method: "PATCH".into(),
            uri: "/apis/example.org/v1/namespaces/default/items/m1?fieldManager=u2".into(),
            headers: vec![("content-type".into(), "application/merge-patch+json".into())],
            body: serde_json::to_vec(&json!({
                "spec": {
                    "entries": [
                        {"name": "e0", "v": 1},
                        {"name": "e2", "v": 2, "w": 1}
                    ]
                }
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(resp.status, 200, "u2 merge patch: {:?}", resp.body);

    // 3. Manager A applies e0 only -> e2 must be removed completely because u2 owns only w, not name.
    let resp = server.handle_http(
        &CapturedRequest {
            method: "PATCH".into(),
            uri: "/apis/example.org/v1/namespaces/default/items/m1?fieldManager=mgr-a".into(),
            headers: vec![("content-type".into(), "application/apply-patch+yaml".into())],
            body: serde_json::to_vec(&json!({
                "apiVersion": "example.org/v1",
                "kind": "Item",
                "metadata": {"name": "m1"},
                "spec": {
                    "entries": [
                        {"name": "e0", "v": 1}
                    ]
                }
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(resp.status, 200, "drop e2 apply: {:?}", resp.body);
    let entries = server.get_object(&key).unwrap()["spec"]["entries"]
        .as_array()
        .cloned()
        .unwrap();
    assert_eq!(entries, vec![json!({"name": "e0", "v": 1})]);

    // 4. Re-adding e2 with w:9 must NOT false-conflict with u2 (stale path was cleared).
    let resp = server.handle_http(
        &CapturedRequest {
            method: "PATCH".into(),
            uri: "/apis/example.org/v1/namespaces/default/items/m1?fieldManager=mgr-a".into(),
            headers: vec![("content-type".into(), "application/apply-patch+yaml".into())],
            body: serde_json::to_vec(&json!({
                "apiVersion": "example.org/v1",
                "kind": "Item",
                "metadata": {"name": "m1"},
                "spec": {
                    "entries": [
                        {"name": "e0", "v": 1},
                        {"name": "e2", "w": 9}
                    ]
                }
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(resp.status, 200, "re-add e2 apply: {:?}", resp.body);

    // 5. Retention case: if mgr-b explicitly owns e2's merge key field `name` (via Apply),
    // mgr-a omitting e2 must keep e2 alive with mgr-b's fields.
    let resp = server.handle_http(
        &CapturedRequest {
            method: "PATCH".into(),
            uri: "/apis/example.org/v1/namespaces/default/items/m1?fieldManager=mgr-b".into(),
            headers: vec![("content-type".into(), "application/apply-patch+yaml".into())],
            body: serde_json::to_vec(&json!({
                "apiVersion": "example.org/v1",
                "kind": "Item",
                "metadata": {"name": "m1"},
                "spec": {
                    "entries": [
                        {"name": "e2", "k": "keep"}
                    ]
                }
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(resp.status, 200, "mgr-b apply e2: {:?}", resp.body);
    let resp = server.handle_http(
        &CapturedRequest {
            method: "PATCH".into(),
            uri: "/apis/example.org/v1/namespaces/default/items/m1?fieldManager=mgr-a".into(),
            headers: vec![("content-type".into(), "application/apply-patch+yaml".into())],
            body: serde_json::to_vec(&json!({
                "apiVersion": "example.org/v1",
                "kind": "Item",
                "metadata": {"name": "m1"},
                "spec": {
                    "entries": [
                        {"name": "e0", "v": 1}
                    ]
                }
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(resp.status, 200, "mgr-a omit co-owned e2: {:?}", resp.body);
    let entries = server.get_object(&key).unwrap()["spec"]["entries"]
        .as_array()
        .cloned()
        .unwrap();
    assert_eq!(
        entries,
        vec![
            json!({"name": "e0", "v": 1}),
            json!({"name": "e2", "k": "keep"})
        ]
    );
}

#[test]
fn delete_rejects_mistyped_preconditions_with_400_and_cr_scale_allows_rvless_updates() {
    let mut reg = ResourceRegistry::with_default_builtins();
    let scaled_gvr = GvrSelector::new("example.org", "v1", "scalables");
    reg.register_builtin(cupeler_k8s_model::ResourceRegistration {
        gvr: scaled_gvr.clone(),
        kind: "Scalable".into(),
        namespaced: true,
        has_status_subresource: true,
        has_scale_subresource: true,
        is_crd: true,
        allow_unconditional_update: false,
        generation_strategy: GenerationStrategy::SpecOnly,
        list_topologies: BTreeMap::new(),
    });
    let mut server = InMemoryApiServer::new(reg);
    let clock = ManualClock::new(100);
    let key = ObjectKey::namespaced(scaled_gvr, "default", "s1");
    server.seed_object(key.clone(), json!({"spec": {"replicas": 2}}));

    // 1. Mistyped DeleteOptions.preconditions return 400 without deleting.
    let before = server.get_object(&key).unwrap().clone();
    for bad_body in [
        json!({"preconditions": {"resourceVersion": 5}}),
        json!({"preconditions": {"uid": 123}}),
        json!({"preconditions": "bad"}),
    ] {
        server.reset_step_ledger();
        let resp = server.handle_http(
            &CapturedRequest {
                method: "DELETE".into(),
                uri: "/apis/example.org/v1/namespaces/default/scalables/s1".into(),
                headers: vec![("content-type".into(), "application/json".into())],
                body: serde_json::to_vec(&bad_body).unwrap(),
            },
            &clock,
        );
        assert_eq!(resp.status, 400, "body={bad_body}");
        assert_eq!(server.get_object(&key).unwrap(), &before);
        assert!(!server.mutated_server());
    }

    // 2. Custom-resource PUT /scale without RV succeeds (ScaleREST parity).
    let put_no_rv = server.handle_http(
        &CapturedRequest {
            method: "PUT".into(),
            uri: "/apis/example.org/v1/namespaces/default/scalables/s1/scale".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: serde_json::to_vec(&json!({
                "apiVersion": "autoscaling/v1",
                "kind": "Scale",
                "metadata": {"name": "s1", "namespace": "default"},
                "spec": {"replicas": 4}
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(put_no_rv.status, 200, "{:?}", put_no_rv.body);
    assert_eq!(
        server.get_object(&key).unwrap()["spec"]["replicas"],
        json!(4)
    );

    // 3. PATCH /scale clearing RV succeeds (ScaleREST parity).
    let patch_clear_rv = server.handle_http(
        &CapturedRequest {
            method: "PATCH".into(),
            uri: "/apis/example.org/v1/namespaces/default/scalables/s1/scale".into(),
            headers: vec![("content-type".into(), "application/merge-patch+json".into())],
            body: serde_json::to_vec(&json!({
                "metadata": {"resourceVersion": null},
                "spec": {"replicas": 5}
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(patch_clear_rv.status, 200, "{:?}", patch_clear_rv.body);
    assert_eq!(
        server.get_object(&key).unwrap()["spec"]["replicas"],
        json!(5)
    );

    // 4. Stale RV supplied on PUT or PATCH /scale still returns 409 Conflict.
    let put_stale = server.handle_http(
        &CapturedRequest {
            method: "PUT".into(),
            uri: "/apis/example.org/v1/namespaces/default/scalables/s1/scale".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: serde_json::to_vec(&json!({
                "apiVersion": "autoscaling/v1",
                "kind": "Scale",
                "metadata": {"name": "s1", "namespace": "default", "resourceVersion": "999999"},
                "spec": {"replicas": 1}
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(put_stale.status, 409);

    let patch_stale = server.handle_http(
        &CapturedRequest {
            method: "PATCH".into(),
            uri: "/apis/example.org/v1/namespaces/default/scalables/s1/scale".into(),
            headers: vec![("content-type".into(), "application/merge-patch+json".into())],
            body: serde_json::to_vec(&json!({
                "metadata": {"resourceVersion": "999999"},
                "spec": {"replicas": 1}
            }))
            .unwrap(),
        },
        &clock,
    );
    assert_eq!(patch_stale.status, 409);
    assert_eq!(
        server.get_object(&key).unwrap()["spec"]["replicas"],
        json!(5)
    );
}

#[test]
fn ssa_omitting_co_owned_list_builtin_and_empty_other_manager() {
    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);

    // 1. Built-in Deployment container env: mgr-a applies env, user merge-patches value,
    //    mgr-a omits env -> 200 and env is removed (real kube-apiserver parity).
    let dep_key = ObjectKey::namespaced(deploy_gvr(), "default", "web");
    let dep_uri = "/apis/apps/v1/namespaces/default/deployments/web";
    let dep_a = server.handle_http(
        &ssa_req(
            &format!("{dep_uri}?fieldManager=mgr-a"),
            &json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web", "namespace": "default"},
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [{
                                "name": "app",
                                "image": "nginx:1",
                                "env": [{"name": "FOO", "value": "1"}]
                            }]
                        }
                    }
                }
            }),
        ),
        &clock,
    );
    assert_eq!(
        dep_a.status,
        201,
        "{}",
        String::from_utf8_lossy(&dep_a.body)
    );

    let dep_u = server.handle_http(
        &merge_req(
            &format!("{dep_uri}?fieldManager=user"),
            &json!({
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [{
                                "name": "app",
                                "env": [{"name": "FOO", "value": "2"}]
                            }]
                        }
                    }
                }
            }),
        ),
        &clock,
    );
    assert_eq!(
        dep_u.status,
        200,
        "{}",
        String::from_utf8_lossy(&dep_u.body)
    );

    let dep_omit = server.handle_http(
        &ssa_req(
            &format!("{dep_uri}?fieldManager=mgr-a"),
            &json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web", "namespace": "default"},
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [{
                                "name": "app",
                                "image": "nginx:1"
                            }]
                        }
                    }
                }
            }),
        ),
        &clock,
    );
    assert_eq!(
        dep_omit.status,
        200,
        "{}",
        String::from_utf8_lossy(&dep_omit.body)
    );
    let dep_obj = server.get_object(&dep_key).unwrap();
    assert!(
        dep_obj["spec"]["template"]["spec"]["containers"][0]
            .get("env")
            .is_none(),
        "expected env to be removed on Deployment, got {dep_obj}"
    );

    // 2. Custom resource where other manager applied empty list (f:mapEntries: {}):
    //    mgr-a applies [e1], mgr-b applies [], mgr-a omits mapEntries -> 200 and mapEntries removed.
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "w1");
    let w_uri = "/apis/example.io/v1/namespaces/default/widgets/w1";
    let w_a = server.handle_http(
        &ssa_req(
            &format!("{w_uri}?fieldManager=mgr-a"),
            &json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "default"},
                "spec": {
                    "replicas": 1,
                    "mapEntries": [{"name": "e1", "val": "v1"}]
                }
            }),
        ),
        &clock,
    );
    assert_eq!(w_a.status, 201, "{}", String::from_utf8_lossy(&w_a.body));

    let w_b = server.handle_http(
        &ssa_req(
            &format!("{w_uri}?fieldManager=mgr-b"),
            &json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "default"},
                "spec": {
                    "mapEntries": []
                }
            }),
        ),
        &clock,
    );
    assert_eq!(w_b.status, 200, "{}", String::from_utf8_lossy(&w_b.body));

    let w_omit = server.handle_http(
        &ssa_req(
            &format!("{w_uri}?fieldManager=mgr-a"),
            &json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "default"},
                "spec": {
                    "replicas": 1
                }
            }),
        ),
        &clock,
    );
    assert_eq!(
        w_omit.status,
        200,
        "{}",
        String::from_utf8_lossy(&w_omit.body)
    );
    let w_obj = server.get_object(&w_key).unwrap();
    assert!(
        w_obj["spec"].get("mapEntries").is_none(),
        "expected mapEntries to be removed when other manager owns only empty entry, got {w_obj}"
    );
}

#[test]
fn ssa_k8s_io_crd_and_drop_spec_empty_list_vs_empty_object() {
    let mut reg = registry_with_crds();
    let k8s_io_crd = GvrSelector::new("parity.networking.k8s.io", "v1", "k8sitems");
    let mut lists = BTreeMap::new();
    lists.insert(
        "/spec/entries".into(),
        ListTopology::MapByKeys(vec!["name".into()]),
    );
    reg.register_crd(k8s_io_crd.clone(), "K8sItem", true, true, lists);
    assert!(reg.is_crd(&k8s_io_crd));
    assert!(!reg.is_crd(&deploy_gvr()));
    assert!(!reg.is_crd(&svc_gvr()));

    let mut server = InMemoryApiServer::new(reg);
    let clock = ManualClock::new(1_700_000_000);

    // 1. CRD inside *.k8s.io group must return 422 (not treated as built-in).
    let k_uri = "/apis/parity.networking.k8s.io/v1/namespaces/default/k8sitems/k1";
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{k_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "parity.networking.k8s.io/v1",
                        "kind": "K8sItem",
                        "metadata": {"name": "k1", "namespace": "default"},
                        "spec": {"replicas": 1, "entries": [{"name": "e1", "v": 1}]}
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    &format!("{k_uri}?fieldManager=u2"),
                    &json!({"spec": {"entries": [{"name": "e1", "v": 2}]}}),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{k_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "parity.networking.k8s.io/v1",
                        "kind": "K8sItem",
                        "metadata": {"name": "k1", "namespace": "default"},
                        "spec": {"replicas": 1}
                    }),
                ),
                &clock,
            )
            .status,
        422
    );

    // 2. Trace 1: mgr-c applies spec:{entries:[]} against live non-empty list,
    //    then mgr-a drops whole spec -> 200 and spec is removed.
    let w1_key = ObjectKey::namespaced(widget_gvr(), "default", "drop-list");
    let w1_uri = "/apis/example.io/v1/namespaces/default/widgets/drop-list";
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{w1_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "drop-list", "namespace": "default"},
                        "spec": {"mapEntries": [{"name": "e1", "val": "v1"}]}
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{w1_uri}?fieldManager=mgr-c"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "drop-list", "namespace": "default"},
                        "spec": {"mapEntries": []}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{w1_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "drop-list", "namespace": "default"}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert!(
        server.get_object(&w1_key).unwrap().get("spec").is_none(),
        "spec should be removed when other manager only applied empty list"
    );

    // 3. Trace 2: mgr-c applies spec:{}, then mgr-a drops whole spec -> 422.
    let w2_uri = "/apis/example.io/v1/namespaces/default/widgets/drop-obj";
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{w2_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "drop-obj", "namespace": "default"},
                        "spec": {"mapEntries": [{"name": "e1", "val": "v1"}]}
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{w2_uri}?fieldManager=mgr-c"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "drop-obj", "namespace": "default"},
                        "spec": {}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{w2_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "drop-obj", "namespace": "default"}
                    }),
                ),
                &clock,
            )
            .status,
        422
    );
}

#[test]
fn ssa_empty_associative_list_start_and_crd_object_meta_empty_maps() {
    let apply_fields_for = |obj: &Value, manager: &str| -> Option<Value> {
        obj["metadata"]["managedFields"]
            .as_array()?
            .iter()
            .find(|e| e["manager"] == manager && e["operation"] == "Apply")
            .map(|e| e["fieldsV1"].clone())
    };

    let mut server = InMemoryApiServer::new(registry_with_crds());
    let clock = ManualClock::new(1_700_000_000);

    // 1. MapByKeys starting empty alongside sibling `replicas: 1`:
    //    mgr-b owns only `f:replicas`, and mgr-a omitting `spec` returns 200.
    let map_key = ObjectKey::namespaced(widget_gvr(), "default", "empty-map-start");
    let map_uri = "/apis/example.io/v1/namespaces/default/widgets/empty-map-start";
    let resp = server.handle_http(
        &ssa_req(
            &format!("{map_uri}?fieldManager=mgr-b"),
            &json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "empty-map-start", "namespace": "default"},
                "spec": {"replicas": 1, "mapEntries": []}
            }),
        ),
        &clock,
    );
    assert_eq!(resp.status, 201, "{}", String::from_utf8_lossy(&resp.body));
    let fields_b = apply_fields_for(server.get_object(&map_key).unwrap(), "mgr-b").unwrap();
    assert_eq!(fields_b.pointer("/f:spec/f:replicas"), Some(&json!({})));
    assert_eq!(fields_b.pointer("/f:spec/f:mapEntries"), None);
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{map_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "empty-map-start", "namespace": "default"},
                        "spec": {"mapEntries": [{"name": "x", "val": "1"}]}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{map_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "empty-map-start", "namespace": "default"}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server.get_object(&map_key).unwrap()["spec"],
        json!({"replicas": 1})
    );

    // 2. Set starting empty alongside sibling `replicas: 1`:
    //    mgr-b owns only `f:replicas`, and mgr-a omitting `spec` returns 200.
    let set_key = ObjectKey::namespaced(widget_gvr(), "default", "empty-set-start");
    let set_uri = "/apis/example.io/v1/namespaces/default/widgets/empty-set-start";
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{set_uri}?fieldManager=mgr-b"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "empty-set-start", "namespace": "default"},
                        "spec": {"replicas": 1, "setTags": []}
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    let set_fields_b = apply_fields_for(server.get_object(&set_key).unwrap(), "mgr-b").unwrap();
    assert_eq!(set_fields_b.pointer("/f:spec/f:replicas"), Some(&json!({})));
    assert_eq!(set_fields_b.pointer("/f:spec/f:setTags"), None);
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{set_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "empty-set-start", "namespace": "default"},
                        "spec": {"setTags": ["alpha"]}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{set_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "empty-set-start", "namespace": "default"}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server.get_object(&set_key).unwrap()["spec"],
        json!({"replicas": 1})
    );

    // 2b. Single-manager empty associative list followed by `spec: {}` returns 200
    //     and removes `spec` completely (matching live kube-apiserver v1.34.3).
    let single_key = ObjectKey::namespaced(widget_gvr(), "default", "empty-list-then-empty-spec");
    let single_uri = "/apis/example.io/v1/namespaces/default/widgets/empty-list-then-empty-spec";
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{single_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "empty-list-then-empty-spec", "namespace": "default"},
                        "spec": {"replicas": 1, "mapEntries": []}
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server.get_object(&single_key).unwrap()["spec"],
        json!({"replicas": 1, "mapEntries": []})
    );
    let single_after = server.handle_http(
        &ssa_req(
            &format!("{single_uri}?fieldManager=mgr-a"),
            &json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "empty-list-then-empty-spec", "namespace": "default"},
                "spec": {}
            }),
        ),
        &clock,
    );
    assert_eq!(
        single_after.status,
        200,
        "{}",
        String::from_utf8_lossy(&single_after.body)
    );
    let single_obj = server.get_object(&single_key).unwrap();
    assert!(
        single_obj.get("spec").is_none(),
        "expected spec removed, got {single_obj}"
    );
    assert_eq!(
        apply_fields_for(single_obj, "mgr-a")
            .unwrap()
            .pointer("/f:spec"),
        Some(&json!({}))
    );

    // 3. Atomic list starting empty still acquires ownership and conflicts on overwrite.
    let atom_key = ObjectKey::namespaced(widget_gvr(), "default", "empty-atomic");
    let atom_uri = "/apis/example.io/v1/namespaces/default/widgets/empty-atomic";
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{atom_uri}?fieldManager=mgr-b"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "empty-atomic", "namespace": "default"},
                        "spec": {"atomicItems": []}
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    let atom_fields_b = apply_fields_for(server.get_object(&atom_key).unwrap(), "mgr-b").unwrap();
    assert_eq!(
        atom_fields_b.pointer("/f:spec/f:atomicItems"),
        Some(&json!({}))
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{atom_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "empty-atomic", "namespace": "default"},
                        "spec": {"atomicItems": [1]}
                    }),
                ),
                &clock,
            )
            .status,
        409
    );

    // 4. CRD top-level ObjectMeta labels/annotations empty-map cleanup (single-manager
    //    and co-owner), preserving explicit empty ownership and no-op repeat without RV bump,
    //    paired with `spec: {}` control returning 422.
    for (name, field, entry_key) in [
        ("meta-labels", "labels", "app"),
        ("meta-ann", "annotations", "note"),
    ] {
        let key = ObjectKey::namespaced(widget_gvr(), "default", name);
        let uri = format!("/apis/example.io/v1/namespaces/default/widgets/{name}");
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{uri}?fieldManager=mgr-a"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": name, "namespace": "default", field: {entry_key: "one"}},
                            "spec": {"replicas": 1}
                        }),
                    ),
                    &clock,
                )
                .status,
            201
        );
        let clear = server.handle_http(
            &ssa_req(
                &format!("{uri}?fieldManager=mgr-a"),
                &json!({
                    "apiVersion": "example.io/v1",
                    "kind": "Widget",
                    "metadata": {"name": name, "namespace": "default", field: {}},
                    "spec": {"replicas": 1}
                }),
            ),
            &clock,
        );
        assert_eq!(
            clear.status,
            200,
            "{}",
            String::from_utf8_lossy(&clear.body)
        );
        let after = server.get_object(&key).unwrap();
        assert!(after["metadata"].get(field).is_none());
        let rv_after_clear = after["metadata"]["resourceVersion"].clone();
        let fields_a = apply_fields_for(after, "mgr-a").unwrap();
        assert_eq!(
            fields_a.pointer(&format!("/f:metadata/f:{field}")),
            Some(&json!({}))
        );
        assert_eq!(
            fields_a.pointer(&format!("/f:metadata/f:{field}/f:{entry_key}")),
            None
        );

        // No-op repeat must not bump resourceVersion.
        let repeat = server.handle_http(
            &ssa_req(
                &format!("{uri}?fieldManager=mgr-a"),
                &json!({
                    "apiVersion": "example.io/v1",
                    "kind": "Widget",
                    "metadata": {"name": name, "namespace": "default", field: {}},
                    "spec": {"replicas": 1}
                }),
            ),
            &clock,
        );
        assert_eq!(repeat.status, 200);
        assert_eq!(
            server.get_object(&key).unwrap()["metadata"]["resourceVersion"],
            rv_after_clear
        );

        // Control: explicit `spec: {}` emptying a non-empty CRD `spec` still returns 422.
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{uri}?fieldManager=mgr-a"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": name, "namespace": "default", field: {}},
                            "spec": {}
                        }),
                    ),
                    &clock,
                )
                .status,
            422
        );

        // Co-owner variant: mgr-a adds, mgr-b co-owns empty map, mgr-a omits -> 200,
        // then mgr-a non-force re-add -> 409, force re-add -> 200 and takes over.
        let co_name = format!("{name}-co");
        let co_key = ObjectKey::namespaced(widget_gvr(), "default", &co_name);
        let co_uri = format!("/apis/example.io/v1/namespaces/default/widgets/{co_name}");
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{co_uri}?fieldManager=mgr-a"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": co_name, "namespace": "default", field: {entry_key: "one"}},
                            "spec": {"replicas": 1}
                        }),
                    ),
                    &clock,
                )
                .status,
            201
        );
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{co_uri}?fieldManager=mgr-b"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": co_name, "namespace": "default", field: {}}
                        }),
                    ),
                    &clock,
                )
                .status,
            200
        );
        assert_eq!(
            server.get_object(&co_key).unwrap()["metadata"][field][entry_key],
            json!("one")
        );
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{co_uri}?fieldManager=mgr-a"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": co_name, "namespace": "default"},
                            "spec": {"replicas": 1}
                        }),
                    ),
                    &clock,
                )
                .status,
            200
        );
        let co_after = server.get_object(&co_key).unwrap();
        assert!(co_after["metadata"].get(field).is_none());
        let co_fields_b = apply_fields_for(co_after, "mgr-b").unwrap();
        assert_eq!(
            co_fields_b.pointer(&format!("/f:metadata/f:{field}")),
            Some(&json!({}))
        );
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{co_uri}?fieldManager=mgr-a"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": co_name, "namespace": "default", field: {entry_key: "two"}},
                            "spec": {"replicas": 1}
                        }),
                    ),
                    &clock,
                )
                .status,
            409
        );
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{co_uri}?fieldManager=mgr-a&force=true"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": co_name, "namespace": "default", field: {entry_key: "two"}},
                            "spec": {"replicas": 1}
                        }),
                    ),
                    &clock,
                )
                .status,
            200
        );
        let co_forced = server.get_object(&co_key).unwrap();
        assert_eq!(co_forced["metadata"][field][entry_key], json!("two"));
        assert!(
            apply_fields_for(co_forced, "mgr-b")
                .and_then(|f| f.pointer(&format!("/f:metadata/f:{field}")).cloned())
                .is_none()
        );

        // Fresh empty-object ownership: mgr-b owns normalized absent metadata.{field}
        // (non-force populating conflicts with 409) and present empty `spec: {}`
        // (non-force populating succeeds with 200 on CRDs and retains mgr-b ownership).
        let fresh_name = format!("{name}-empty-leaf");
        let fresh_key = ObjectKey::namespaced(widget_gvr(), "default", &fresh_name);
        let fresh_uri = format!("/apis/example.io/v1/namespaces/default/widgets/{fresh_name}");
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{fresh_uri}?fieldManager=mgr-b"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": fresh_name, "namespace": "default", field: {}},
                            "spec": {}
                        }),
                    ),
                    &clock,
                )
                .status,
            201
        );
        assert!(
            server.get_object(&fresh_key).unwrap()["metadata"]
                .get(field)
                .is_none()
        );
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{fresh_uri}?fieldManager=mgr-a"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": fresh_name, "namespace": "default", field: {entry_key: "one"}}
                        }),
                    ),
                    &clock,
                )
                .status,
            409
        );
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{fresh_uri}?fieldManager=mgr-a"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": fresh_name, "namespace": "default"},
                            "spec": {"replicas": 1}
                        }),
                    ),
                    &clock,
                )
                .status,
            200
        );
        assert_eq!(
            apply_fields_for(server.get_object(&fresh_key).unwrap(), "mgr-b")
                .unwrap()
                .pointer("/f:spec"),
            Some(&json!({}))
        );
        assert_eq!(
            server
                .handle_http(
                    &ssa_req(
                        &format!("{fresh_uri}?fieldManager=mgr-a"),
                        &json!({
                            "apiVersion": "example.io/v1",
                            "kind": "Widget",
                            "metadata": {"name": fresh_name, "namespace": "default"}
                        }),
                    ),
                    &clock,
                )
                .status,
            422
        );
    }

    // 4b. Nested present empty object (`spec.opts: {}`) on a CRD allows non-force and
    //     force populating without stripping mgr-b's empty-object ownership.
    let opts_key = ObjectKey::namespaced(widget_gvr(), "default", "crd-empty-opts");
    let opts_uri = "/apis/example.io/v1/namespaces/default/widgets/crd-empty-opts";
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{opts_uri}?fieldManager=mgr-b"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "crd-empty-opts", "namespace": "default"},
                        "spec": {"opts": {}}
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{opts_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "crd-empty-opts", "namespace": "default"},
                        "spec": {"opts": {"k": "v"}}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{opts_uri}?fieldManager=mgr-a&force=true"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "crd-empty-opts", "namespace": "default"},
                        "spec": {"opts": {"k": "v2"}}
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    assert_eq!(
        apply_fields_for(server.get_object(&opts_key).unwrap(), "mgr-b")
            .unwrap()
            .pointer("/f:spec/f:opts"),
        Some(&json!({}))
    );
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{opts_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {"name": "crd-empty-opts", "namespace": "default"}
                    }),
                ),
                &clock,
            )
            .status,
        422
    );

    // 5. Co-owned `/metadata/ownerReferences` emptying on a CRD returns 200 and removes
    //    `ownerReferences` (not 422).
    let own_key = ObjectKey::namespaced(widget_gvr(), "default", "meta-owners");
    let own_uri = "/apis/example.io/v1/namespaces/default/widgets/meta-owners";
    assert_eq!(
        server
            .handle_http(
                &ssa_req(
                    &format!("{own_uri}?fieldManager=mgr-a"),
                    &json!({
                        "apiVersion": "example.io/v1",
                        "kind": "Widget",
                        "metadata": {
                            "name": "meta-owners",
                            "namespace": "default",
                            "ownerReferences": [{
                                "apiVersion": "v1",
                                "kind": "ConfigMap",
                                "name": "cm-1",
                                "uid": "uid-1"
                            }]
                        },
                        "spec": {"replicas": 1}
                    }),
                ),
                &clock,
            )
            .status,
        201
    );
    assert_eq!(
        server
            .handle_http(
                &merge_req(
                    &format!("{own_uri}?fieldManager=u2"),
                    &json!({
                        "metadata": {
                            "ownerReferences": [{
                                "apiVersion": "v1",
                                "kind": "ConfigMap",
                                "name": "cm-2",
                                "uid": "uid-1"
                            }]
                        }
                    }),
                ),
                &clock,
            )
            .status,
        200
    );
    let own_after = server.handle_http(
        &ssa_req(
            &format!("{own_uri}?fieldManager=mgr-a"),
            &json!({
                "apiVersion": "example.io/v1",
                "kind": "Widget",
                "metadata": {"name": "meta-owners", "namespace": "default"},
                "spec": {"replicas": 1}
            }),
        ),
        &clock,
    );
    assert_eq!(
        own_after.status,
        200,
        "{}",
        String::from_utf8_lossy(&own_after.body)
    );
    assert!(
        server.get_object(&own_key).unwrap()["metadata"]
            .get("ownerReferences")
            .is_none()
    );
}
