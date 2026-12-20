//! Live `kube::runtime::Controller` loop wiring `KubeClusterPort`,
//! `KubeSandboxBackend`, `LeaseElector`, and the HTTP probe/metrics server.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cupeler_sandbox::backend::SandboxBackend;
use cupeler_sandbox::kube_backend::{EgressCanaryConfig, KubeSandboxBackend, KubeSandboxConfig};
use cupeler_types::Cupel;
use futures::future::{self, Either};
use futures::{StreamExt, pin_mut};
use kube::ResourceExt;
use kube::api::Api;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::watcher;
use thiserror::Error;
use tokio::runtime::Handle;
use tokio::sync::{Mutex, watch};

use crate::http_server::{RuntimeMetrics, spawn_http_server};
use crate::kube_port::{KubeClusterPort, KubeClusterPortConfig};
use crate::leader::{LeaderConfig, LeaseElector};
use crate::logging::{LogFormat, LogLevel};
use crate::port::{ClusterPort, PortError};
use crate::reconciler::{ReconcileOutcome, reconcile_cupel};

/// Configuration for running the live `cupeler` controller runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Optional namespace to watch; `None` watches `Cupel` resources across all namespaces.
    pub namespace: Option<String>,
    /// Namespace hosting the `cupeler` controller itself (used for `NetworkPolicy` ingress).
    pub controller_namespace: String,
    /// Whether to require `coordination.k8s.io/v1` `Lease` leader election before reconciling.
    pub leader_elect: bool,
    /// Leader election parameters (used when `leader_elect` is `true`).
    pub leader: LeaderConfig,
    /// Bind address for the `/healthz`, `/readyz`, and `/metrics` HTTP/1.1 server.
    pub metrics_bind_addr: SocketAddr,
    /// Maximum concurrent `kube::runtime::Controller` reconciliations (`>= 1`).
    pub concurrency: u16,
    /// Optional egress canary probe verified before booting shadow operator Pods.
    pub egress_canary: Option<EgressCanaryConfig>,
    /// Maximum retained observation frames per `(target, footprint)`.
    pub max_observation_frames: usize,
    /// Maximum retained `(target, footprint)` observation scopes.
    pub max_observation_scopes: usize,
    /// Requeue backoff after a reconciliation error (seconds, `>= 1`).
    pub error_requeue_secs: u64,
    /// Structured log output format.
    pub log_format: LogFormat,
    /// Minimum structured log severity.
    pub log_level: LogLevel,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        let port_defaults = KubeClusterPortConfig::default();
        Self {
            namespace: None,
            controller_namespace: "cupeler-system".into(),
            leader_elect: true,
            leader: LeaderConfig::default(),
            metrics_bind_addr: "0.0.0.0:8080".parse().expect("valid default socket addr"),
            concurrency: 4,
            egress_canary: None,
            max_observation_frames: port_defaults.max_observation_frames,
            max_observation_scopes: port_defaults.max_observation_scopes,
            error_requeue_secs: 15,
            log_format: LogFormat::Json,
            log_level: LogLevel::Info,
        }
    }
}

impl RuntimeConfig {
    /// Validates runtime configuration invariants before starting listeners or watches.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if self.controller_namespace.trim().is_empty() {
            return Err(RuntimeError::Config(
                "controller namespace must not be empty".into(),
            ));
        }
        if self.concurrency == 0 {
            return Err(RuntimeError::Config("concurrency must be >= 1".into()));
        }
        if self.error_requeue_secs == 0 {
            return Err(RuntimeError::Config(
                "error-requeue-seconds must be >= 1".into(),
            ));
        }
        if self.max_observation_frames == 0 {
            return Err(RuntimeError::Config(
                "max-observation-frames must be >= 1".into(),
            ));
        }
        if self.max_observation_scopes == 0 {
            return Err(RuntimeError::Config(
                "max-observation-scopes must be >= 1".into(),
            ));
        }
        if let Some(canary) = &self.egress_canary {
            if canary.probe_host.trim().is_empty() || canary.probe_host.trim().starts_with('-') {
                return Err(RuntimeError::Config(
                    "egress-canary-host must be non-empty and must not start with `-`".into(),
                ));
            }
            if canary.probe_port == 0 {
                return Err(RuntimeError::Config(
                    "egress-canary-port must be non-zero".into(),
                ));
            }
        }
        if self.leader_elect {
            self.leader.validate().map_err(RuntimeError::Config)?;
        }
        Ok(())
    }
}

/// Errors returned by [`run_controller`] and [`run_controller_with_ports`].
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// Invalid runtime configuration.
    #[error("invalid runtime configuration: {0}")]
    Config(String),
    /// Failed to bind the HTTP health/metrics listener.
    #[error("failed to bind HTTP probe/metrics server: {0}")]
    HttpBind(#[source] std::io::Error),
    /// Controller loop terminated unexpectedly.
    #[error("controller runtime error: {0}")]
    Controller(String),
}

/// Pair of synchronous controller ports driven inside `spawn_blocking`.
pub struct RuntimePorts<C, S> {
    /// Host cluster port.
    pub cluster: C,
    /// Shadow sandbox backend.
    pub sandboxes: S,
}

#[derive(Debug)]
struct ReconcileTaskError(String);

impl fmt::Display for ReconcileTaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ReconcileTaskError {}

impl From<PortError> for ReconcileTaskError {
    fn from(err: PortError) -> Self {
        Self(err.to_string())
    }
}

/// Maps a [`ReconcileOutcome`] from [`reconcile_cupel`] into a
/// `kube::runtime::controller::Action`.
#[must_use]
pub fn map_outcome_to_action(outcome: ReconcileOutcome) -> Action {
    match outcome {
        ReconcileOutcome::AwaitChange => Action::await_change(),
        ReconcileOutcome::RequeueImmediate => Action::requeue(Duration::ZERO),
        ReconcileOutcome::RequeueAfterSecs(secs) => {
            Action::requeue(Duration::from_secs(secs.max(1)))
        }
    }
}

struct ControllerCtx<C, S> {
    ports: Arc<Mutex<RuntimePorts<C, S>>>,
    metrics: Arc<RuntimeMetrics>,
    error_requeue_secs: u64,
}

async fn wait_for_true(mut rx: watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn run_controller_epoch<C, S>(
    client: kube::Client,
    namespace: Option<String>,
    concurrency: u16,
    ctx: Arc<ControllerCtx<C, S>>,
    stop_rx: watch::Receiver<bool>,
) where
    C: ClusterPort + Send + 'static,
    S: SandboxBackend + Send + 'static,
{
    let cupel_api: Api<Cupel> = match namespace.as_deref() {
        Some(ns) => Api::namespaced(client, ns),
        None => Api::all(client),
    };

    let rt_config = kube::runtime::Config::default().concurrency(concurrency);
    let controller = Controller::new(cupel_api, watcher::Config::default())
        .with_config(rt_config)
        .graceful_shutdown_on(wait_for_true(stop_rx));

    let stream = controller.run(
        |obj: Arc<Cupel>, ctx: Arc<ControllerCtx<C, S>>| async move {
            let ns = obj.namespace().unwrap_or_default();
            let name = obj.name_any();
            let started = Instant::now();
            let guard = Arc::clone(&ctx.ports).lock_owned().await;
            let ns_clone = ns.clone();
            let name_clone = name.clone();
            let join_res = tokio::task::spawn_blocking(move || {
                let mut guard = guard;
                let ports = &mut *guard;
                reconcile_cupel(
                    &ns_clone,
                    &name_clone,
                    &mut ports.cluster,
                    &mut ports.sandboxes,
                )
            })
            .await;

            let elapsed = started.elapsed();
            match join_res {
                Ok(Ok(outcome)) => {
                    ctx.metrics.record_reconcile_success(outcome, elapsed);
                    tracing::info!(
                        namespace = %ns,
                        name = %name,
                        outcome = ?outcome,
                        duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                        "reconciled cupel"
                    );
                    Ok(map_outcome_to_action(outcome))
                }
                Ok(Err(err)) => {
                    ctx.metrics.record_reconcile_error(elapsed);
                    tracing::warn!(
                        namespace = %ns,
                        name = %name,
                        error = %err,
                        duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                        "cupel reconciliation failed"
                    );
                    Err(ReconcileTaskError::from(err))
                }
                Err(join_err) => {
                    ctx.metrics.record_reconcile_error(elapsed);
                    tracing::error!(
                        namespace = %ns,
                        name = %name,
                        error = %join_err,
                        "reconciliation blocking task failed"
                    );
                    Err(ReconcileTaskError(join_err.to_string()))
                }
            }
        },
        |_obj: Arc<Cupel>, _err: &ReconcileTaskError, ctx: Arc<ControllerCtx<C, S>>| {
            Action::requeue(Duration::from_secs(ctx.error_requeue_secs.max(1)))
        },
        ctx,
    );

    pin_mut!(stream);
    while let Some(item) = stream.next().await {
        match item {
            Ok((_obj_ref, _action)) => {}
            Err(err) => {
                let obj_desc = match &err {
                    kube::runtime::controller::Error::ReconcilerFailed(_, r) => obj_ref_label(r),
                    _ => String::new(),
                };
                tracing::debug!(error = %err, object = %obj_desc, "controller stream event error");
            }
        }
    }
}

fn obj_ref_label(obj_ref: &ObjectRef<kube::core::DynamicObject>) -> String {
    match &obj_ref.namespace {
        Some(ns) => format!("{ns}/{}", obj_ref.name),
        None => obj_ref.name.clone(),
    }
}

/// Runs the live controller using the provided [`ClusterPort`] and
/// [`SandboxBackend`] implementations until `shutdown` resolves.
pub async fn run_controller_with_ports<C, S>(
    config: RuntimeConfig,
    client: kube::Client,
    ports: RuntimePorts<C, S>,
    shutdown: impl Future<Output = ()> + Send + Sync + 'static,
) -> Result<(), RuntimeError>
where
    C: ClusterPort + Send + 'static,
    S: SandboxBackend + Send + 'static,
{
    config.validate()?;

    let metrics = Arc::new(RuntimeMetrics::new());
    let http_server = spawn_http_server(config.metrics_bind_addr, Arc::clone(&metrics))
        .await
        .map_err(RuntimeError::HttpBind)?;
    metrics.set_live(true);
    metrics.set_ready(false);
    tracing::info!(addr = %http_server.local_addr(), "started HTTP probe and metrics server");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });

    let ctx = Arc::new(ControllerCtx {
        ports: Arc::new(Mutex::new(ports)),
        metrics: Arc::clone(&metrics),
        error_requeue_secs: config.error_requeue_secs,
    });

    if !config.leader_elect {
        metrics.set_ready(true);
        let (stop_tx, stop_rx) = watch::channel(false);
        let epoch = tokio::spawn(run_controller_epoch(
            client,
            config.namespace,
            config.concurrency,
            ctx,
            stop_rx,
        ));
        wait_for_true(shutdown_rx).await;
        metrics.set_ready(false);
        let _ = stop_tx.send(true);
        let _ = epoch.await;
    } else {
        let elector = LeaseElector::new(client.clone(), config.leader);
        let mut leader_rx = elector.subscribe();
        let (elector_stop_tx, elector_stop_rx) = watch::channel(false);
        let elector_task = tokio::spawn(elector.run(elector_stop_rx));

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if *leader_rx.borrow() {
                metrics.set_leader_elected(true);
                metrics.set_ready(true);
                let (epoch_stop_tx, epoch_stop_rx) = watch::channel(false);
                let epoch = tokio::spawn(run_controller_epoch(
                    client.clone(),
                    config.namespace.clone(),
                    config.concurrency,
                    Arc::clone(&ctx),
                    epoch_stop_rx,
                ));

                // Wait until either process shutdown or loss of leadership.
                let mut should_exit = false;
                loop {
                    if *shutdown_rx.borrow() {
                        should_exit = true;
                        break;
                    }
                    if !*leader_rx.borrow() {
                        break;
                    }
                    let shut_fut = shutdown_rx.changed();
                    let lead_fut = leader_rx.changed();
                    pin_mut!(shut_fut, lead_fut);
                    match future::select(shut_fut, lead_fut).await {
                        Either::Left(_) => {
                            should_exit = true;
                            break;
                        }
                        Either::Right(_) => {}
                    }
                }

                metrics.set_ready(false);
                metrics.set_leader_elected(false);
                let _ = epoch_stop_tx.send(true);
                let _ = epoch.await;
                if should_exit {
                    break;
                }
            } else {
                metrics.set_ready(false);
                metrics.set_leader_elected(false);
                let shut_fut = shutdown_rx.changed();
                let lead_fut = leader_rx.changed();
                pin_mut!(shut_fut, lead_fut);
                if matches!(future::select(shut_fut, lead_fut).await, Either::Left(_)) {
                    break;
                }
            }
        }

        let _ = elector_stop_tx.send(true);
        let _ = elector_task.await;
    }

    metrics.set_ready(false);
    metrics.set_live(false);
    http_server.shutdown().await;
    shutdown_task.abort();
    Ok(())
}

/// Runs the live `cupeler` controller backed by [`KubeClusterPort`] and
/// [`KubeSandboxBackend`] until `shutdown` resolves.
pub async fn run_controller(
    config: RuntimeConfig,
    client: kube::Client,
    shutdown: impl Future<Output = ()> + Send + Sync + 'static,
) -> Result<(), RuntimeError> {
    config.validate()?;
    let handle = Handle::current();
    let cluster = KubeClusterPort::new(
        client.clone(),
        handle.clone(),
        KubeClusterPortConfig {
            max_observation_frames: config.max_observation_frames,
            max_observation_scopes: config.max_observation_scopes,
        },
    );
    let sandboxes = KubeSandboxBackend::new(
        client.clone(),
        handle,
        KubeSandboxConfig {
            controller_namespace: config.controller_namespace.clone(),
            egress_canary: config.egress_canary.clone(),
        },
    );
    run_controller_with_ports(
        config,
        client,
        RuntimePorts { cluster, sandboxes },
        shutdown,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use cupeler_sandbox::backend::InMemorySandboxBackend;
    use http::{Request, Response, StatusCode};
    use kube::client::Body;
    use serde_json::json;
    use tower::service_fn;

    use crate::port::InMemoryCluster;

    use super::*;

    fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(fut);
    }

    fn mock_cupel_api_client(
        list_calls: Arc<AtomicUsize>,
        cupel_doc: serde_json::Value,
    ) -> kube::Client {
        let svc = service_fn(move |req: Request<Body>| {
            let list_calls = Arc::clone(&list_calls);
            let cupel_doc = cupel_doc.clone();
            async move {
                let query = req.uri().query().unwrap_or("");
                if query.contains("watch=true") {
                    // Emit an empty watch stream that stays open briefly until dropped.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(Bytes::new()))
                            .expect("resp"),
                    );
                }
                list_calls.fetch_add(1, Ordering::SeqCst);
                let body = json!({
                    "apiVersion": "cupeler.org/v1alpha1",
                    "kind": "CupelList",
                    "metadata": { "resourceVersion": "1" },
                    "items": [cupel_doc]
                });
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(Bytes::from(body.to_string())))
                    .expect("resp"))
            }
        });
        kube::Client::new(svc, "default")
    }

    #[test]
    fn maps_outcomes_and_validates_runtime_config() {
        assert_eq!(
            map_outcome_to_action(ReconcileOutcome::AwaitChange),
            Action::await_change()
        );
        assert_eq!(
            map_outcome_to_action(ReconcileOutcome::RequeueImmediate),
            Action::requeue(Duration::ZERO)
        );
        assert_eq!(
            map_outcome_to_action(ReconcileOutcome::RequeueAfterSecs(45)),
            Action::requeue(Duration::from_secs(45))
        );
        assert_eq!(
            map_outcome_to_action(ReconcileOutcome::RequeueAfterSecs(0)),
            Action::requeue(Duration::from_secs(1))
        );

        let cfg = RuntimeConfig::default();
        assert!(cfg.validate().is_ok());

        let mut bad = cfg.clone();
        bad.controller_namespace = " ".into();
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.concurrency = 0;
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.error_requeue_secs = 0;
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.max_observation_frames = 0;
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.max_observation_scopes = 0;
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.egress_canary = Some(EgressCanaryConfig {
            probe_host: "-bad".into(),
            probe_port: 443,
        });
        assert!(bad.validate().is_err());

        bad = cfg;
        bad.egress_canary = Some(EgressCanaryConfig {
            probe_host: "example.com".into(),
            probe_port: 0,
        });
        assert!(bad.validate().is_err());
    }

    #[test]
    fn run_controller_with_ports_dispatches_and_shuts_down_cleanly() {
        run_async(async {
            let cupel_json = json!({
                "apiVersion": "cupeler.org/v1alpha1",
                "kind": "Cupel",
                "metadata": {
                    "name": "demo",
                    "namespace": "default",
                    "resourceVersion": "1",
                    "generation": 1
                },
                "spec": {
                    "targetRef": {
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "missing-op",
                        "namespace": "default"
                    }
                }
            });
            let cupel: Cupel = serde_json::from_value(cupel_json.clone()).expect("cupel");
            let list_calls = Arc::new(AtomicUsize::new(0));
            let client = mock_cupel_api_client(Arc::clone(&list_calls), cupel_json);

            let mut cluster = InMemoryCluster::default();
            cluster.upsert_cupel(cupel);
            let sandboxes = InMemorySandboxBackend::default();

            let cfg = RuntimeConfig {
                namespace: Some("default".into()),
                leader_elect: false,
                metrics_bind_addr: "127.0.0.1:0".parse().expect("addr"),
                concurrency: 2,
                error_requeue_secs: 1,
                ..RuntimeConfig::default()
            };

            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(run_controller_with_ports(
                cfg,
                client,
                RuntimePorts { cluster, sandboxes },
                async move {
                    let _ = rx.await;
                },
            ));

            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(list_calls.load(Ordering::SeqCst) >= 1);

            let _ = tx.send(());
            let res = task.await.expect("join");
            assert!(res.is_ok());
        });
    }

    #[test]
    fn run_controller_with_leader_election_acquires_gates_and_releases() {
        run_async(async {
            use http_body_util::BodyExt;
            use std::sync::Mutex as StdMutex;

            #[derive(Default)]
            struct Shared {
                lease: Option<serde_json::Value>,
                next_rv: u64,
                cupel_lists: usize,
            }

            let shared = Arc::new(StdMutex::new(Shared {
                lease: None,
                next_rv: 1,
                cupel_lists: 0,
            }));

            let cupel_json = json!({
                "apiVersion": "cupeler.org/v1alpha1",
                "kind": "Cupel",
                "metadata": {
                    "name": "demo",
                    "namespace": "default",
                    "resourceVersion": "1",
                    "generation": 1
                },
                "spec": {
                    "targetRef": {
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "missing-op",
                        "namespace": "default"
                    }
                }
            });

            let svc = service_fn({
                let shared = Arc::clone(&shared);
                let cupel_json = cupel_json.clone();
                move |req: Request<Body>| {
                    let shared = Arc::clone(&shared);
                    let cupel_json = cupel_json.clone();
                    async move {
                        let method = req.method().as_str().to_string();
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or("").to_string();
                        let body_bytes = req.into_body().collect().await.expect("body").to_bytes();

                        if path.contains("/leases") {
                            let mut st = shared.lock().expect("lock");
                            return match method.as_str() {
                                "GET" => match st.lease.clone() {
                                    Some(l) => Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Body::from(Bytes::from(l.to_string())))
                                            .expect("resp"),
                                    ),
                                    None => Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .header("content-type", "application/json")
                                        .body(Body::from(Bytes::from(
                                            json!({
                                                "kind": "Status",
                                                "apiVersion": "v1",
                                                "status": "Failure",
                                                "reason": "NotFound",
                                                "message": "NotFound",
                                                "code": 404
                                            })
                                            .to_string(),
                                        )))
                                        .expect("resp")),
                                },
                                "POST" => {
                                    let mut doc: serde_json::Value =
                                        serde_json::from_slice(&body_bytes).expect("json");
                                    let rv = st.next_rv.to_string();
                                    st.next_rv += 1;
                                    doc["metadata"]["resourceVersion"] = json!(rv);
                                    st.lease = Some(doc.clone());
                                    Ok(Response::builder()
                                        .status(StatusCode::CREATED)
                                        .header("content-type", "application/json")
                                        .body(Body::from(Bytes::from(doc.to_string())))
                                        .expect("resp"))
                                }
                                "PUT" => {
                                    let mut doc: serde_json::Value =
                                        serde_json::from_slice(&body_bytes).expect("json");
                                    let rv = st.next_rv.to_string();
                                    st.next_rv += 1;
                                    doc["metadata"]["resourceVersion"] = json!(rv);
                                    st.lease = Some(doc.clone());
                                    Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Body::from(Bytes::from(doc.to_string())))
                                        .expect("resp"))
                                }
                                _ => Ok(Response::builder()
                                    .status(StatusCode::METHOD_NOT_ALLOWED)
                                    .body(Body::from(Bytes::new()))
                                    .expect("resp")),
                            };
                        }

                        if query.contains("watch=true") {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Body::from(Bytes::new()))
                                .expect("resp"));
                        }

                        shared.lock().expect("lock").cupel_lists += 1;
                        let body = json!({
                            "apiVersion": "cupeler.org/v1alpha1",
                            "kind": "CupelList",
                            "metadata": { "resourceVersion": "1" },
                            "items": [cupel_json]
                        });
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(Bytes::from(body.to_string())))
                            .expect("resp"))
                    }
                }
            });

            let client = kube::Client::new(svc, "default");
            let cupel: Cupel = serde_json::from_value(cupel_json).expect("cupel");
            let mut cluster = InMemoryCluster::default();
            cluster.upsert_cupel(cupel);
            let sandboxes = InMemorySandboxBackend::default();

            let cfg = RuntimeConfig {
                namespace: Some("default".into()),
                leader_elect: true,
                leader: LeaderConfig {
                    lease_name: "cupeler-leader".into(),
                    lease_namespace: "cupeler-system".into(),
                    identity: "test-pod-1".into(),
                    lease_duration_secs: 15,
                    renew_deadline_secs: 10,
                    retry_period_secs: 1,
                },
                metrics_bind_addr: "127.0.0.1:0".parse().expect("addr"),
                concurrency: 1,
                error_requeue_secs: 1,
                ..RuntimeConfig::default()
            };

            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(run_controller_with_ports(
                cfg,
                client,
                RuntimePorts { cluster, sandboxes },
                async move {
                    let _ = rx.await;
                },
            ));

            tokio::time::sleep(Duration::from_millis(250)).await;
            {
                let st = shared.lock().expect("lock");
                assert!(st.cupel_lists >= 1, "leader should start controller watch");
                assert_eq!(
                    st.lease
                        .as_ref()
                        .and_then(|l| l["spec"]["holderIdentity"].as_str()),
                    Some("test-pod-1")
                );
            }

            let _ = tx.send(());
            assert!(task.await.expect("join").is_ok());

            let st = shared.lock().expect("lock");
            assert!(
                st.lease
                    .as_ref()
                    .and_then(|l| l["spec"].get("holderIdentity"))
                    .is_none(),
                "lease holderIdentity should be cleared on shutdown"
            );
        });
    }
}
