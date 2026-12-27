use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cupeler_k8s_model::{
    GvrSelector, InMemoryApiServer, KubeHarness, ManualClock, ObjectKey, ResourceRegistry,
};
use cupeler_kube_runtime::{
    ActiveEpochSlot, ControllerRunner, ControllerRunnerConfig, FinalizerEvent, FinalizerPatchError,
    IntentError, IntentReceipt, LeaderConfig, ReconcileContext, ReconcileOutcome, RuntimeMetrics,
    RvFinalizerPatcher, StatusPatchError, StatusPatcher, WriteAheadIntent, is_leadership_lost,
    run_blocking_with_context, run_finalizer, run_leader_supervisor, wait_and_mark_ready,
};
use http::{Request, Response, StatusCode};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, DeleteParams, PostParams};
use kube::client::Body;
use kube::core::object::HasStatus;
use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{oneshot, watch};
use tower::service_fn;

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[kube(
    group = "example.org",
    version = "v1",
    kind = "Widget",
    namespaced,
    status = "WidgetStatus"
)]
struct WidgetSpec {
    #[serde(default)]
    replicas: i32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
struct WidgetStatus {
    #[serde(default)]
    phase: String,
    #[serde(default)]
    conditions: Vec<WidgetCondition>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
struct WidgetCondition {
    #[serde(rename = "type")]
    type_: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_transition_time: Option<String>,
}

fn widget_gvr() -> GvrSelector {
    GvrSelector::new("example.org", "v1", "widgets")
}

fn cm_gvr() -> GvrSelector {
    GvrSelector::core("v1", "configmaps")
}

fn registry() -> ResourceRegistry {
    let mut reg = ResourceRegistry::with_default_builtins();
    let mut lists = BTreeMap::new();
    lists.insert(
        "/status/conditions".into(),
        cupeler_k8s_model::ListTopology::MapByKeys(vec!["type".into()]),
    );
    reg.register_crd(widget_gvr(), "Widget", true, true, lists);
    reg
}

fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(fut);
}

#[test]
fn run_finalizer_and_rv_finalizer_patcher_lifecycle() {
    let mut server = InMemoryApiServer::new(registry());
    let clock = ManualClock::new(1_700_000_000);
    let mut harness = KubeHarness::new("default");
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "w1");
    server.seed_object(w_key.clone(), json!({"spec": {"replicas": 1}}));

    // 1. First run_finalizer adds the finalizer and returns AwaitChange.
    let w: Widget = harness
        .run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
            Api::<Widget>::namespaced(client, "default")
                .get("w1")
                .await
                .unwrap()
        })
        .unwrap();
    let outcome = harness
        .run_atomic(&mut server, &clock, &w, async |client, _c, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            run_finalizer(&api, "example.org/fin", Arc::new(obj.clone()), |_| async {
                Ok::<ReconcileOutcome, std::io::Error>(ReconcileOutcome::AwaitChange)
            })
            .await
            .unwrap()
        })
        .unwrap();
    assert_eq!(outcome, ReconcileOutcome::AwaitChange);
    assert_eq!(
        server.get_object(&w_key).unwrap()["metadata"]["finalizers"],
        json!(["example.org/fin"])
    );

    // 2. Second run_finalizer runs Apply and returns RequeueAfter.
    let w_fin: Widget = harness
        .run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
            Api::<Widget>::namespaced(client, "default")
                .get("w1")
                .await
                .unwrap()
        })
        .unwrap();
    let saw_apply = Arc::new(AtomicBool::new(false));
    let saw_apply_c = Arc::clone(&saw_apply);
    let apply_out = harness
        .run_atomic(&mut server, &clock, &w_fin, async |client, _c, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            run_finalizer(
                &api,
                "example.org/fin",
                Arc::new(obj.clone()),
                |ev| async move {
                    if matches!(ev, FinalizerEvent::Apply(_)) {
                        saw_apply_c.store(true, Ordering::SeqCst);
                    }
                    Ok::<ReconcileOutcome, std::io::Error>(ReconcileOutcome::requeue_after_secs(10))
                },
            )
            .await
            .unwrap()
        })
        .unwrap();
    assert!(saw_apply.load(Ordering::SeqCst));
    assert_eq!(
        apply_out,
        ReconcileOutcome::RequeueAfter(Duration::from_secs(10))
    );

    // 3. Delete sets deletionTimestamp; Cleanup removes finalizer and deletes object.
    harness
        .run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
            Api::<Widget>::namespaced(client, "default")
                .delete("w1", &DeleteParams::default())
                .await
                .unwrap()
        })
        .unwrap();
    let w_del: Widget = harness
        .run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
            Api::<Widget>::namespaced(client, "default")
                .get("w1")
                .await
                .unwrap()
        })
        .unwrap();
    let saw_cleanup = Arc::new(AtomicBool::new(false));
    let saw_cleanup_c = Arc::clone(&saw_cleanup);
    harness
        .run_atomic(&mut server, &clock, &w_del, async |client, _c, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            run_finalizer(
                &api,
                "example.org/fin",
                Arc::new(obj.clone()),
                |ev| async move {
                    if matches!(ev, FinalizerEvent::Cleanup(_)) {
                        saw_cleanup_c.store(true, Ordering::SeqCst);
                    }
                    Ok::<ReconcileOutcome, std::io::Error>(ReconcileOutcome::AwaitChange)
                },
            )
            .await
            .unwrap()
        })
        .unwrap();
    assert!(saw_cleanup.load(Ordering::SeqCst));
    assert!(server.get_object(&w_key).is_none());

    // 4. RvFinalizerPatcher idempotence + remove + stale RV conflict.
    let w2_key = ObjectKey::namespaced(widget_gvr(), "default", "w2");
    server.seed_object(w2_key.clone(), json!({"spec": {"replicas": 1}}));
    let w2: Widget = harness
        .run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
            Api::<Widget>::namespaced(client, "default")
                .get("w2")
                .await
                .unwrap()
        })
        .unwrap();
    let added = harness
        .run_atomic(&mut server, &clock, &w2, async |client, _c, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            RvFinalizerPatcher::ensure_present(&api, obj, "example.org/rv-fin")
                .await
                .unwrap()
        })
        .unwrap()
        .expect("should add finalizer");
    // Second ensure_present is a zero-write no-op.
    server.reset_step_ledger();
    let noop = harness
        .run_atomic(&mut server, &clock, &added, async |client, _c, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            RvFinalizerPatcher::ensure_present(&api, obj, "example.org/rv-fin")
                .await
                .unwrap()
        })
        .unwrap();
    assert!(noop.is_none());
    assert!(!server.mutated_server());

    // Removing with stale RV fails with 409.
    let mut stale = added.clone();
    stale.metadata.resource_version = Some("999".into());
    let stale_err = harness
        .run_atomic(&mut server, &clock, &stale, async |client, _c, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            RvFinalizerPatcher::remove(&api, obj, "example.org/rv-fin").await
        })
        .unwrap()
        .unwrap_err();
    assert!(matches!(stale_err, FinalizerPatchError::Kube(kube::Error::Api(s)) if s.code == 409));

    // Removing with fresh RV clears finalizer cleanly.
    let removed = harness
        .run_atomic(&mut server, &clock, &added, async |client, _c, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            RvFinalizerPatcher::remove(&api, obj, "example.org/rv-fin")
                .await
                .unwrap()
        })
        .unwrap()
        .expect("should remove finalizer");
    assert!(removed.finalizers().is_empty());

    // Second remove is a zero-write no-op.
    server.reset_step_ledger();
    let noop_rm = harness
        .run_atomic(&mut server, &clock, &removed, async |client, _c, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            RvFinalizerPatcher::remove(&api, obj, "example.org/rv-fin")
                .await
                .unwrap()
        })
        .unwrap();
    assert!(noop_rm.is_none());
    assert!(!server.mutated_server());
}

#[test]
fn status_patcher_preserves_transition_time_suppresses_noops_and_supports_ssa() {
    let mut server = InMemoryApiServer::new(registry());
    let mut clock = ManualClock::new(1_700_000_000);
    let mut harness = KubeHarness::new("default");
    let w_key = ObjectKey::namespaced(widget_gvr(), "default", "sw1");
    server.seed_object(w_key.clone(), json!({"spec": {"replicas": 1}}));

    let desired_false = WidgetStatus {
        phase: "Pending".into(),
        conditions: vec![WidgetCondition {
            type_: "Ready".into(),
            status: "False".into(),
            reason: Some("Starting".into()),
            last_transition_time: None,
        }],
    };

    // 1. Initial write stamps lastTransitionTime from ManualClock.
    let w0: Widget = harness
        .run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
            Api::<Widget>::namespaced(client, "default")
                .get("sw1")
                .await
                .unwrap()
        })
        .unwrap();
    let w1 = harness
        .run_atomic(&mut server, &clock, &w0, async |client, clk, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            StatusPatcher::new(clk)
                .replace_if_changed(&api, obj, &desired_false)
                .await
                .unwrap()
        })
        .unwrap()
        .expect("initial status write");
    let ts0 = w1.status().unwrap().conditions[0]
        .last_transition_time
        .clone()
        .unwrap();

    // 2. Advance clock; unchanged condition status preserves ts0 AND issues zero writes.
    clock.advance_secs(60);
    server.reset_step_ledger();
    let noop = harness
        .run_atomic(&mut server, &clock, &w1, async |client, clk, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            StatusPatcher::new(clk)
                .replace_if_changed(&api, obj, &desired_false)
                .await
                .unwrap()
        })
        .unwrap();
    assert!(noop.is_none());
    assert!(!server.mutated_server(), "unchanged status must not write");

    // 3. Status transition updates lastTransitionTime and writes.
    let desired_true = WidgetStatus {
        phase: "Ready".into(),
        conditions: vec![WidgetCondition {
            type_: "Ready".into(),
            status: "True".into(),
            reason: Some("Synced".into()),
            last_transition_time: None,
        }],
    };
    let w2 = harness
        .run_atomic(&mut server, &clock, &w1, async |client, clk, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            StatusPatcher::new(clk)
                .replace_if_changed(&api, obj, &desired_true)
                .await
                .unwrap()
        })
        .unwrap()
        .expect("transition write");
    let ts1 = w2.status().unwrap().conditions[0]
        .last_transition_time
        .clone()
        .unwrap();
    assert_ne!(ts0, ts1);

    // 4. Stale RV returns 409 Conflict.
    let mut stale = w2.clone();
    stale.metadata.resource_version = Some("999".into());
    let conflict = harness
        .run_atomic(&mut server, &clock, &stale, async |client, clk, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            StatusPatcher::new(clk)
                .replace_if_changed(&api, obj, &desired_false)
                .await
        })
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        conflict,
        cupeler_kube_runtime::StatusPatchError::Kube(kube::Error::Api(s)) if s.code == 409
    ));

    // 5. SSA mode writes cleanly and suppresses identical no-ops.
    let w3 = harness
        .run_atomic(&mut server, &clock, &w2, async |client, clk, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            StatusPatcher::new(clk)
                .with_conditions_pointer("/conditions")
                .with_ssa("widget-ctl", true)
                .replace_if_changed(
                    &api,
                    obj,
                    &WidgetStatus {
                        phase: "Settled".into(),
                        conditions: desired_true.conditions.clone(),
                    },
                )
                .await
                .unwrap()
        })
        .unwrap()
        .expect("ssa status write");
    assert_eq!(w3.status().unwrap().phase, "Settled");
    assert_eq!(
        w3.status().unwrap().conditions[0]
            .last_transition_time
            .as_deref(),
        Some(ts1.as_str())
    );
    server.reset_step_ledger();
    let ssa_noop = harness
        .run_atomic(&mut server, &clock, &w3, async |client, clk, obj| {
            let api: Api<Widget> = Api::namespaced(client, "default");
            StatusPatcher::new(clk)
                .with_ssa("widget-ctl", true)
                .replace_if_changed(
                    &api,
                    obj,
                    &WidgetStatus {
                        phase: "Settled".into(),
                        conditions: desired_true.conditions.clone(),
                    },
                )
                .await
                .unwrap()
        })
        .unwrap();
    assert!(ssa_noop.is_none());
    assert!(!server.mutated_server());
}

#[test]
fn write_ahead_intent_and_epoch_guarded_client() {
    let mut server = InMemoryApiServer::new(registry());
    let clock = ManualClock::new(1_700_000_042);
    let mut harness = KubeHarness::new("default");
    let cm_key = ObjectKey::namespaced(cm_gvr(), "default", "intent-cm");
    server.seed_object(cm_key, json!({"data": {"k": "v"}}));

    let cm0: ConfigMap = harness
        .run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
            Api::<ConfigMap>::namespaced(client, "default")
                .get("intent-cm")
                .await
                .unwrap()
        })
        .unwrap();

    let receipt = WriteAheadIntent::prepare_receipt("tok-1", &clock, vec!["step-a".to_string()]);
    assert!(WriteAheadIntent::matches_token(Some(&receipt), "tok-1"));
    assert!(!WriteAheadIntent::matches_token(Some(&receipt), "tok-2"));

    let cm1 = harness
        .run_atomic(&mut server, &clock, &cm0, async |client, _c, obj| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            WriteAheadIntent::persist_annotation(&api, obj, "example.org/intent", &receipt)
                .await
                .unwrap()
        })
        .unwrap();
    let read_back: Option<IntentReceipt<Vec<String>>> =
        WriteAheadIntent::read_annotation(&cm1, "example.org/intent").unwrap();
    assert_eq!(read_back.as_ref(), Some(&receipt));

    // Identical persist is a zero-write no-op.
    server.reset_step_ledger();
    let _ = harness
        .run_atomic(&mut server, &clock, &cm1, async |client, _c, obj| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            WriteAheadIntent::persist_annotation(&api, obj, "example.org/intent", &receipt)
                .await
                .unwrap()
        })
        .unwrap();
    assert!(!server.mutated_server());

    // Clear removes annotation once; second clear is a zero-write no-op.
    let cm2 = harness
        .run_atomic(&mut server, &clock, &cm1, async |client, _c, obj| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            WriteAheadIntent::clear_annotation(&api, obj, "example.org/intent")
                .await
                .unwrap()
        })
        .unwrap()
        .expect("annotation cleared");
    assert!(
        WriteAheadIntent::read_annotation::<_, Vec<String>>(&cm2, "example.org/intent")
            .unwrap()
            .is_none()
    );
    server.reset_step_ledger();
    let noop_clear = harness
        .run_atomic(&mut server, &clock, &cm2, async |client, _c, obj| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            WriteAheadIntent::clear_annotation(&api, obj, "example.org/intent")
                .await
                .unwrap()
        })
        .unwrap();
    assert!(noop_clear.is_none());
    assert!(!server.mutated_server());

    // Epoch-guarded kube::Client allows GET when inactive, blocks mutations.
    run_async(async {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let svc = service_fn(move |_req: Request<Body>| {
            let calls = Arc::clone(&calls_c);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let body = json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "x", "namespace": "default"}
                });
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(Bytes::from(body.to_string())))
                        .unwrap(),
                )
            }
        });
        let slot = ActiveEpochSlot::new();
        let client = slot.guard_client(kube::Client::new(svc, "default"));
        let api: Api<ConfigMap> = Api::namespaced(client, "default");

        // Inactive: GET succeeds, POST fails closed without invoking transport.
        assert!(api.get("x").await.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let err = api
            .create(&PostParams::default(), &ConfigMap::default())
            .await
            .unwrap_err();
        assert!(
            is_leadership_lost(&err),
            "expected LeadershipLostError, got {err}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Active via RAII guard: POST succeeds; dropping guard blocks again.
        let guard = slot.enter();
        assert!(
            api.create(&PostParams::default(), &ConfigMap::default())
                .await
                .is_ok()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        drop(guard);

        let err2 = api.delete("x", &DeleteParams::default()).await.unwrap_err();
        assert!(is_leadership_lost(&err2));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn controller_runner_serves_probes_metrics_and_handles_coalesced_reacquire() {
    run_async(async {
        let list_calls = Arc::new(AtomicUsize::new(0));
        let list_calls_c = Arc::clone(&list_calls);
        let svc = service_fn(move |req: Request<Body>| {
            let list_calls = Arc::clone(&list_calls_c);
            async move {
                let query = req.uri().query().unwrap_or("");
                if query.contains("watch=true") {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(Bytes::new()))
                            .unwrap(),
                    );
                }
                list_calls.fetch_add(1, Ordering::SeqCst);
                let body = json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMapList",
                    "metadata": {"resourceVersion": "1"},
                    "items": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "cm-1", "namespace": "default"}
                    }]
                });
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(Bytes::from(body.to_string())))
                    .unwrap())
            }
        });
        let client = kube::Client::new(svc, "default");

        let (addr_tx, addr_rx) = oneshot::channel();
        let (shut_tx, shut_rx) = oneshot::channel::<()>();
        let metrics = Arc::new(RuntimeMetrics::with_prefix("demo"));
        let metrics_c = Arc::clone(&metrics);
        let cfg = ControllerRunnerConfig {
            namespace: Some("default".into()),
            leader_elect: false,
            leader: LeaderConfig::new("demo-leader", "default"),
            metrics_bind_addr: "127.0.0.1:0".parse().unwrap(),
            metrics_prefix: "demo".into(),
            concurrency: 1,
            error_requeue_secs: 5,
        };
        let reconciles = Arc::new(AtomicUsize::new(0));
        let reconciles_c = Arc::clone(&reconciles);
        let runner_task = tokio::spawn(
            ControllerRunner::new(cfg)
                .with_metrics(metrics_c)
                .with_bound_addr_sender(addr_tx)
                .run::<ConfigMap, _, _, _, std::io::Error>(
                    client.clone(),
                    reconciles_c,
                    |_obj, ctx: ReconcileContext<Arc<AtomicUsize>>| async move {
                        ctx.state.fetch_add(1, Ordering::SeqCst);
                        Ok(ReconcileOutcome::AwaitChange)
                    },
                    async move {
                        let _ = shut_rx.await;
                    },
                ),
        );

        let _addr = addr_rx.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while reconciles.load(Ordering::SeqCst) == 0 || !metrics.ready.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("controller syncs and reconciles");
        assert!(
            metrics
                .render_prometheus()
                .contains("demo_reconciles_total 1")
        );

        let _ = shut_tx.send(());
        runner_task.await.unwrap().unwrap();
        assert!(!metrics.ready.load(Ordering::Acquire));

        // Coalesced false -> true Dekker-barrier test via run_leader_supervisor.
        let sup_metrics = Arc::new(RuntimeMetrics::with_prefix("sup"));
        let epoch_slot = ActiveEpochSlot::new();
        let (leader_tx, leader_rx) = watch::channel(false);
        let (_health_tx, health_rx) = watch::channel(true);
        let (stop_tx, stop_rx) = watch::channel(false);
        let sup_reconciles = Arc::new(AtomicUsize::new(0));
        let sup_reconciles_c = Arc::clone(&sup_reconciles);
        let list_before = list_calls.load(Ordering::SeqCst);

        let sup = tokio::spawn(run_leader_supervisor::<ConfigMap, _, _, _, std::io::Error>(
            leader_rx,
            health_rx,
            epoch_slot.clone(),
            stop_rx,
            client.clone(),
            epoch_slot.guard_client(client),
            Some("default".into()),
            1,
            sup_reconciles_c,
            Arc::new(|_obj, ctx: ReconcileContext<Arc<AtomicUsize>>| async move {
                ctx.state.fetch_add(1, Ordering::SeqCst);
                Ok(ReconcileOutcome::AwaitChange)
            }),
            Arc::clone(&sup_metrics),
            1,
        ));

        let _ = leader_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), async {
            while list_calls.load(Ordering::SeqCst) <= list_before
                || sup_reconciles.load(Ordering::SeqCst) == 0
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("initial leader epoch");
        let old_epoch = epoch_slot.current().unwrap();
        let prev_reconciles = sup_reconciles.load(Ordering::SeqCst);

        epoch_slot.revoke_and_clear();
        let _ = leader_tx.send(false);
        let _ = leader_tx.send(true);

        tokio::time::timeout(Duration::from_secs(5), async {
            while sup_reconciles.load(Ordering::SeqCst) <= prev_reconciles
                || !epoch_slot.is_active()
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("coalesced reacquire spawns fresh epoch");
        assert!(!old_epoch.is_active());

        let _ = stop_tx.send(true);
        sup.await.unwrap();
        assert!(!epoch_slot.is_active());

        // Exercise wait_and_mark_ready early-return on inactive epoch and ensure CRD type compiles.
        let _crd_marker = std::marker::PhantomData::<CustomResourceDefinition>;
        let (reader, _writer) = kube::runtime::reflector::store::<ConfigMap>();
        let (done_tx, done_rx) = watch::channel(true);
        wait_and_mark_ready(reader, Arc::clone(&sup_metrics), old_epoch, done_rx).await;
        drop(done_tx);
    });
}

#[test]
fn missing_rv_fails_closed_without_sending_requests() {
    run_async(async {
        let requests = Arc::new(AtomicUsize::new(0));
        let req_count = Arc::clone(&requests);
        let svc = service_fn(move |_req: Request<Body>| {
            req_count.fetch_add(1, Ordering::SeqCst);
            async {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .body(Body::from(Bytes::from_static(b"unexpected request")))
                        .expect("resp"),
                )
            }
        });
        let client = kube::Client::new(svc, "default");
        let widgets: Api<Widget> = Api::namespaced(client, "default");
        let clock = ManualClock::new(1_700_000_000);
        let receipt = WriteAheadIntent::prepare_receipt("tok-1", &clock, json!({"step": 1}));

        for rv in [None, Some(String::new())] {
            // RvFinalizerPatcher::ensure_present
            let mut obj_add = Widget::new("w-rv", WidgetSpec { replicas: 1 });
            obj_add.metadata.resource_version.clone_from(&rv);
            let err = RvFinalizerPatcher::ensure_present(&widgets, &obj_add, "example.org/fin")
                .await
                .expect_err("ensure_present must fail closed without RV");
            assert!(matches!(err, FinalizerPatchError::MissingResourceVersion));

            // RvFinalizerPatcher::remove
            let mut obj_rm = Widget::new("w-rv", WidgetSpec { replicas: 1 });
            obj_rm.metadata.resource_version.clone_from(&rv);
            obj_rm.metadata.finalizers = Some(vec!["example.org/fin".into()]);
            let err = RvFinalizerPatcher::remove(&widgets, &obj_rm, "example.org/fin")
                .await
                .expect_err("remove must fail closed without RV");
            assert!(matches!(err, FinalizerPatchError::MissingResourceVersion));

            // WriteAheadIntent::persist_annotation
            let mut obj_persist = Widget::new("w-rv", WidgetSpec { replicas: 1 });
            obj_persist.metadata.resource_version.clone_from(&rv);
            let err = WriteAheadIntent::persist_annotation(
                &widgets,
                &obj_persist,
                "example.org/intent",
                &receipt,
            )
            .await
            .expect_err("persist_annotation must fail closed without RV");
            assert!(matches!(err, IntentError::MissingResourceVersion));

            // WriteAheadIntent::clear_annotation
            let mut obj_clear = Widget::new("w-rv", WidgetSpec { replicas: 1 });
            obj_clear.metadata.resource_version.clone_from(&rv);
            obj_clear
                .metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert("example.org/intent".into(), "{}".into());
            let err =
                WriteAheadIntent::clear_annotation(&widgets, &obj_clear, "example.org/intent")
                    .await
                    .expect_err("clear_annotation must fail closed without RV");
            assert!(matches!(err, IntentError::MissingResourceVersion));

            // StatusPatcher (Replace mode) on Widget (CRD)
            let mut w_status = Widget::new("w-rv", WidgetSpec { replicas: 1 });
            w_status.metadata.resource_version.clone_from(&rv);
            let err = StatusPatcher::new(&clock)
                .replace_if_changed(
                    &widgets,
                    &w_status,
                    WidgetStatus {
                        phase: "Ready".into(),
                        conditions: Vec::new(),
                    },
                )
                .await
                .expect_err("Widget StatusPatcher replace must fail closed without RV");
            assert!(matches!(err, StatusPatchError::MissingResourceVersion));

            // StatusPatcher (Replace mode) on Deployment (built-in)
            let deployments: Api<Deployment> = Api::namespaced(
                kube::Client::new(
                    service_fn({
                        let req_count = Arc::clone(&requests);
                        move |_req: Request<Body>| {
                            req_count.fetch_add(1, Ordering::SeqCst);
                            async {
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                                        .body(Body::from(Bytes::from_static(b"unexpected request")))
                                        .expect("resp"),
                                )
                            }
                        }
                    }),
                    "default",
                ),
                "default",
            );
            let mut dep = Deployment::default();
            dep.metadata.name = Some("dep-rv".into());
            dep.metadata.resource_version.clone_from(&rv);
            let err = StatusPatcher::new(&clock)
                .replace_if_changed(
                    &deployments,
                    &dep,
                    k8s_openapi::api::apps::v1::DeploymentStatus {
                        replicas: Some(1),
                        ..Default::default()
                    },
                )
                .await
                .expect_err("Deployment StatusPatcher replace must fail closed without RV");
            assert!(matches!(err, StatusPatchError::MissingResourceVersion));
        }

        assert_eq!(
            requests.load(Ordering::SeqCst),
            0,
            "missing/empty RV must fail before issuing any HTTP request"
        );
    });
}

#[test]
fn rv_finalizer_patcher_works_on_configmap_without_has_status() {
    let mut server = InMemoryApiServer::new(registry());
    let clock = ManualClock::new(1_700_000_000);
    let mut harness = KubeHarness::new("default");
    let cm_key = ObjectKey::namespaced(cm_gvr(), "default", "cm-fin");
    server.seed_object(cm_key.clone(), json!({"data": {"a": "b"}}));

    let cm: ConfigMap = harness
        .run_atomic(&mut server, &clock, &(), async |client, _c, ()| {
            Api::<ConfigMap>::namespaced(client, "default")
                .get("cm-fin")
                .await
                .unwrap()
        })
        .unwrap();

    let added = harness
        .run_atomic(&mut server, &clock, &cm, async |client, _c, obj| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            RvFinalizerPatcher::ensure_present(&api, obj, "example.org/cm-fin")
                .await
                .unwrap()
        })
        .unwrap()
        .expect("should add finalizer to ConfigMap");
    assert_eq!(added.finalizers(), &["example.org/cm-fin".to_string()]);

    let removed = harness
        .run_atomic(&mut server, &clock, &added, async |client, _c, obj| {
            let api: Api<ConfigMap> = Api::namespaced(client, "default");
            RvFinalizerPatcher::remove(&api, obj, "example.org/cm-fin")
                .await
                .unwrap()
        })
        .unwrap()
        .expect("should remove finalizer from ConfigMap");
    assert!(removed.finalizers().is_empty());
}

#[test]
fn concurrency_two_separates_lock_wait_from_exec_duration_and_skips_leadership_lost_errors() {
    run_async(async {
        let svc = service_fn(move |req: Request<Body>| async move {
            let query = req.uri().query().unwrap_or("");
            if query.contains("watch=true") {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(Bytes::new()))
                        .unwrap(),
                );
            }
            let body = json!({
                "apiVersion": "v1",
                "kind": "ConfigMapList",
                "metadata": {"resourceVersion": "1"},
                "items": [
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "cm-a", "namespace": "default"}
                    },
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "cm-b", "namespace": "default"}
                    }
                ]
            });
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(Bytes::from(body.to_string())))
                .unwrap())
        });
        let client = kube::Client::new(svc, "default");

        let (addr_tx, addr_rx) = oneshot::channel();
        let (shut_tx, shut_rx) = oneshot::channel::<()>();
        let metrics = Arc::new(RuntimeMetrics::with_prefix("conc"));
        let metrics_c = Arc::clone(&metrics);
        let shared = Arc::new(tokio::sync::Mutex::new(()));
        let done_count = Arc::new(AtomicUsize::new(0));
        let done_c = Arc::clone(&done_count);

        let cfg = ControllerRunnerConfig {
            namespace: Some("default".into()),
            leader_elect: false,
            leader: LeaderConfig::new("conc-leader", "default"),
            metrics_bind_addr: "127.0.0.1:0".parse().unwrap(),
            metrics_prefix: "conc".into(),
            concurrency: 2,
            error_requeue_secs: 5,
        };
        let runner_task = tokio::spawn(
            ControllerRunner::new(cfg)
                .with_metrics(metrics_c)
                .with_bound_addr_sender(addr_tx)
                .run::<ConfigMap, _, _, _, cupeler_kube_runtime::BlockingReconcileError<std::io::Error>>(
                    client,
                    shared,
                    move |_obj, ctx: ReconcileContext<Arc<tokio::sync::Mutex<()>>>| {
                        let done = Arc::clone(&done_c);
                        async move {
                            let state = Arc::clone(&ctx.state);
                            let report = run_blocking_with_context(&ctx, state, |_guard, _epoch| {
                                std::thread::sleep(Duration::from_millis(300));
                                Ok::<_, std::io::Error>(ReconcileOutcome::AwaitChange)
                            })
                            .await?;
                            done.fetch_add(1, Ordering::SeqCst);
                            Ok(report.value)
                        }
                    },
                    async move {
                        let _ = shut_rx.await;
                    },
                ),
        );

        let _addr = addr_rx.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while done_count.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("both ConfigMaps reconcile sequentially under mutex");

        let lock_wait_ms = metrics.last_lock_wait_ms.load(Ordering::Relaxed);
        let exec_ms = metrics.last_reconcile_duration_ms.load(Ordering::Relaxed);
        assert!(
            lock_wait_ms >= 250,
            "second reconcile must report lock wait >= 250ms, got {lock_wait_ms}"
        );
        assert!(
            (250..500).contains(&exec_ms),
            "exec duration must reflect ~300ms work and exclude lock wait (250..500ms), got {exec_ms}"
        );
        assert_eq!(metrics.reconcile_errors_total.load(Ordering::Relaxed), 0);

        let _ = shut_tx.send(());
        runner_task.await.unwrap().unwrap();

        // Queued reconcile failing with LeadershipLost must NOT bump reconcile_errors_total.
        let sup_metrics = Arc::new(RuntimeMetrics::with_prefix("sup_ll"));
        let epoch_slot = ActiveEpochSlot::new();
        let (leader_tx, leader_rx) = watch::channel(false);
        let (_health_tx, health_rx) = watch::channel(true);
        let (stop_tx, stop_rx) = watch::channel(false);
        let entered = Arc::new(AtomicUsize::new(0));
        let entered_c = Arc::clone(&entered);
        let dummy_svc = service_fn(move |req: Request<Body>| async move {
            let query = req.uri().query().unwrap_or("");
            if query.contains("watch=true") {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(Bytes::new()))
                        .unwrap(),
                );
            }
            let body = json!({
                "apiVersion": "v1",
                "kind": "ConfigMapList",
                "metadata": {"resourceVersion": "1"},
                "items": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "cm-1", "namespace": "default"}
                }]
            });
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(Bytes::from(body.to_string())))
                .unwrap())
        });
        let dummy_client = kube::Client::new(dummy_svc, "default");
        let sup = tokio::spawn(run_leader_supervisor::<
            ConfigMap,
            _,
            _,
            _,
            cupeler_kube_runtime::BlockingReconcileError<std::io::Error>,
        >(
            leader_rx,
            health_rx,
            epoch_slot.clone(),
            stop_rx,
            dummy_client.clone(),
            epoch_slot.guard_client(dummy_client),
            Some("default".into()),
            1,
            Arc::new(tokio::sync::Mutex::new(())),
            Arc::new(
                move |_obj, ctx: ReconcileContext<Arc<tokio::sync::Mutex<()>>>| {
                    let entered = Arc::clone(&entered_c);
                    async move {
                        entered.fetch_add(1, Ordering::SeqCst);
                        ctx.epoch.revoke();
                        let state = Arc::clone(&ctx.state);
                        let report = run_blocking_with_context(&ctx, state, |_guard, _epoch| {
                            Ok::<_, std::io::Error>(ReconcileOutcome::AwaitChange)
                        })
                        .await?;
                        Ok(report.value)
                    }
                },
            ),
            Arc::clone(&sup_metrics),
            1,
        ));

        let _ = leader_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), async {
            while entered.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("reconcile invoked");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            sup_metrics.reconcile_errors_total.load(Ordering::Relaxed),
            0,
            "LeadershipLost must not increment reconcile_errors_total"
        );
        let _ = stop_tx.send(true);
        sup.await.unwrap();
    });
}

#[test]
fn mid_closure_leadership_loss_dominates_both_outcomes_and_skips_publish() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dummy_svc = service_fn(move |req: Request<Body>| async move {
            let query = req.uri().query().unwrap_or("");
            if query.contains("watch=true") {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(Bytes::new()))
                        .unwrap(),
                );
            }
            let body = json!({
                "apiVersion": "v1",
                "kind": "ConfigMapList",
                "metadata": {"resourceVersion": "1"},
                "items": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "cm-1", "namespace": "default"}
                }]
            });
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(Bytes::from(body.to_string())))
                .unwrap())
        });
        let dummy_client = kube::Client::new(dummy_svc, "default");

        // 1. Mid-closure revocation + plain Err -> BlockingReconcileError::LeadershipLost.
        let slot1 = ActiveEpochSlot::new();
        let epoch1 = slot1.activate_new();
        let ctx1 = ReconcileContext::new(
            dummy_client.clone(),
            Arc::new(tokio::sync::Mutex::new(())),
            epoch1.clone(),
            Arc::new(RuntimeMetrics::with_prefix("mid_ll_1")),
        );
        let state1 = Arc::clone(&ctx1.state);
        let res1 = run_blocking_with_context(&ctx1, state1, |_guard, ep| {
            ep.revoke();
            Err::<(), _>(std::io::Error::other("simulated transient failure"))
        })
        .await;
        assert!(
            matches!(
                res1,
                Err(cupeler_kube_runtime::BlockingReconcileError::LeadershipLost(_))
            ),
            "expected LeadershipLost on Err after mid-closure revoke, got {res1:?}"
        );

        // 2. Mid-closure revocation + Ok -> BlockingReconcileError::LeadershipLost.
        let slot2 = ActiveEpochSlot::new();
        let epoch2 = slot2.activate_new();
        let ctx2 = ReconcileContext::new(
            dummy_client.clone(),
            Arc::new(tokio::sync::Mutex::new(())),
            epoch2.clone(),
            Arc::new(RuntimeMetrics::with_prefix("mid_ll_2")),
        );
        let state2 = Arc::clone(&ctx2.state);
        let res2 = run_blocking_with_context(&ctx2, state2, |_guard, ep| {
            ep.revoke();
            Ok::<_, std::io::Error>(ReconcileOutcome::RequeueImmediate)
        })
        .await;
        assert!(
            matches!(
                res2,
                Err(cupeler_kube_runtime::BlockingReconcileError::LeadershipLost(_))
            ),
            "expected LeadershipLost on Ok after mid-closure revoke, got {res2:?}"
        );

        // 3. Through run_leader_supervisor (blocking): mid-closure revoke + plain Err publishes nothing.
        let sup_metrics = Arc::new(RuntimeMetrics::with_prefix("sup_mid_ll"));
        let epoch_slot = ActiveEpochSlot::new();
        let (leader_tx, leader_rx) = watch::channel(false);
        let (_health_tx, health_rx) = watch::channel(true);
        let (stop_tx, stop_rx) = watch::channel(false);
        let entered = Arc::new(AtomicUsize::new(0));
        let entered_c = Arc::clone(&entered);
        let sup = tokio::spawn(run_leader_supervisor::<
            ConfigMap,
            _,
            _,
            _,
            cupeler_kube_runtime::BlockingReconcileError<std::io::Error>,
        >(
            leader_rx,
            health_rx,
            epoch_slot.clone(),
            stop_rx,
            dummy_client.clone(),
            epoch_slot.guard_client(dummy_client.clone()),
            Some("default".into()),
            1,
            Arc::new(tokio::sync::Mutex::new(())),
            Arc::new(
                move |_obj, ctx: ReconcileContext<Arc<tokio::sync::Mutex<()>>>| {
                    let entered = Arc::clone(&entered_c);
                    async move {
                        entered.fetch_add(1, Ordering::SeqCst);
                        let state = Arc::clone(&ctx.state);
                        let report = run_blocking_with_context(&ctx, state, |_guard, ep| {
                            ep.revoke();
                            Err::<ReconcileOutcome, _>(std::io::Error::other(
                                "mid-closure error after epoch loss",
                            ))
                        })
                        .await?;
                        Ok(report.value)
                    }
                },
            ),
            Arc::clone(&sup_metrics),
            1,
        ));

        let _ = leader_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), async {
            while entered.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("reconcile invoked");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sup_metrics.reconciles_total.load(Ordering::Relaxed), 0);
        assert_eq!(
            sup_metrics.reconcile_errors_total.load(Ordering::Relaxed),
            0,
            "mid-closure LeadershipLost must not increment reconcile_errors_total"
        );
        assert_eq!(
            sup_metrics
                .outcome_await_change_total
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            sup_metrics
                .outcome_requeue_immediate_total
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            sup_metrics
                .outcome_requeue_after_total
                .load(Ordering::Relaxed),
            0
        );
        let _ = stop_tx.send(true);
        sup.await.unwrap();

        // 4. Through run_leader_supervisor (direct async): revoke + Ok(RequeueImmediate) publishes no success or requeue.
        let async_metrics = Arc::new(RuntimeMetrics::with_prefix("sup_mid_ll_async"));
        let async_slot = ActiveEpochSlot::new();
        let (a_leader_tx, a_leader_rx) = watch::channel(false);
        let (_a_health_tx, a_health_rx) = watch::channel(true);
        let (a_stop_tx, a_stop_rx) = watch::channel(false);
        let a_entered = Arc::new(AtomicUsize::new(0));
        let a_entered_c = Arc::clone(&a_entered);
        let async_sup = tokio::spawn(run_leader_supervisor::<ConfigMap, _, _, _, std::io::Error>(
            a_leader_rx,
            a_health_rx,
            async_slot.clone(),
            a_stop_rx,
            dummy_client.clone(),
            async_slot.guard_client(dummy_client),
            Some("default".into()),
            1,
            Arc::new(tokio::sync::Mutex::new(())),
            Arc::new(
                move |_obj, ctx: ReconcileContext<Arc<tokio::sync::Mutex<()>>>| {
                    let entered = Arc::clone(&a_entered_c);
                    async move {
                        entered.fetch_add(1, Ordering::SeqCst);
                        ctx.epoch.revoke();
                        Ok(ReconcileOutcome::RequeueImmediate)
                    }
                },
            ),
            Arc::clone(&async_metrics),
            1,
        ));

        let _ = a_leader_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), async {
            while a_entered.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("async reconcile invoked");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            a_entered.load(Ordering::SeqCst),
            1,
            "stale Ok(RequeueImmediate) must not requeue"
        );
        assert_eq!(async_metrics.reconciles_total.load(Ordering::Relaxed), 0);
        assert_eq!(
            async_metrics.reconcile_errors_total.load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            async_metrics
                .outcome_requeue_immediate_total
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            async_metrics
                .outcome_await_change_total
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            async_metrics
                .last_reconcile_duration_ms
                .load(Ordering::Relaxed),
            0
        );
        let _ = a_stop_tx.send(true);
        async_sup.await.unwrap();
    });
}
