//! Live `kube::runtime::Controller` loop wiring `KubeClusterPort`,
//! `KubeSandboxBackend`, `LeaseElector`, and the HTTP probe/metrics server.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint};
use cupeler_core::quiescence::ObservationFrame;
use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::ClusterSnapshot;
use cupeler_sandbox::backend::{
    ActiveSandboxInfo, SandboxBackend, SandboxError, SandboxRequest, ShadowPollStatus,
    UnusableCleanupReport,
};
use cupeler_sandbox::kube_backend::{EgressCanaryConfig, KubeSandboxBackend, KubeSandboxConfig};
use cupeler_types::{Cupel, CupelStatus, GvrSelector, ObjectKey, StatusStripRule, TargetRef};
use futures::future::{self, Either};
use futures::{StreamExt, pin_mut};
use k8s_openapi::api::apps::v1::Deployment;
use kube::ResourceExt;
use kube::api::Api;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::watcher;
use thiserror::Error;
use tokio::runtime::Handle;
use tokio::sync::{Mutex, oneshot, watch};

use crate::http_server::{RuntimeMetrics, spawn_http_server};
use crate::kube_port::{KubeClusterPort, KubeClusterPortConfig};
use crate::leader::{LeaderConfig, LeaseElector};
use crate::port::{
    ClusterPort, ObjectPreconditions, PortError, ScrubTargetGuard, TargetExpectedRevision,
    TargetWorkloadStatus,
};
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
            concurrency: 1,
            egress_canary: None,
            max_observation_frames: port_defaults.max_observation_frames,
            max_observation_scopes: port_defaults.max_observation_scopes,
            error_requeue_secs: 15,
        }
    }
}

impl RuntimeConfig {
    /// Validates runtime configuration invariants before starting listeners or watches.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if let Some(ns) = &self.namespace
            && ns.trim().is_empty()
        {
            return Err(RuntimeError::Config(
                "namespace must not be empty when specified".into(),
            ));
        }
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

/// Errors returned by [`run_controller`], [`run_controller_with_ports`], and
/// [`run_controller_with_ports_and_bound_addr`].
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

/// Revocable per-epoch leadership token shared across queued and in-flight
/// reconciliations. Once revoked on leadership loss, all queued reconciles and
/// subsequent port/sandbox calls fail closed immediately.
#[derive(Clone, Debug)]
pub(crate) struct LeadershipEpoch {
    active: Arc<AtomicBool>,
}

impl LeadershipEpoch {
    pub(crate) fn new() -> Self {
        Self {
            active: Arc::new(AtomicBool::new(true)),
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) fn revoke(&self) {
        self.active.store(false, Ordering::Release);
    }
}

/// Error returned by the per-request HTTP dispatch guard when leadership has
/// been revoked before a mutating Kubernetes request leaves the process.
#[derive(Debug, Error)]
#[error("leadership lost")]
pub struct LeadershipLostError;

/// Shared slot holding the currently active [`LeadershipEpoch`], cleared
/// synchronously as soon as the leader elector loses or releases leadership.
#[derive(Clone, Default, Debug)]
pub(crate) struct ActiveEpochSlot {
    current: Arc<std::sync::Mutex<Option<LeadershipEpoch>>>,
}

impl ActiveEpochSlot {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn set(&self, epoch: LeadershipEpoch) {
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(epoch);
    }

    pub(crate) fn revoke_and_clear(&self) {
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(epoch) = guard.take() {
            epoch.revoke();
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        let guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().is_some_and(LeadershipEpoch::is_active)
    }
}

/// Wraps a `kube::Client` so every non-read HTTP request checks `epoch_slot`
/// immediately before leaving the process. On inactive epoch, returns
/// `kube::Error::Service(Box<LeadershipLostError>)` without touching the
/// underlying transport.
pub(crate) fn epoch_guarded_kube_client(
    client: kube::Client,
    epoch_slot: ActiveEpochSlot,
) -> kube::Client {
    let default_ns = client.default_namespace().to_string();
    let svc = tower::service_fn(move |req: http::Request<kube::client::Body>| {
        let client = client.clone();
        let epoch_slot = epoch_slot.clone();
        async move {
            if !matches!(
                *req.method(),
                http::Method::GET | http::Method::HEAD | http::Method::OPTIONS
            ) && !epoch_slot.is_active()
            {
                return Err(
                    Box::new(LeadershipLostError) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            client
                .send(req)
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)
        }
    });
    kube::Client::new(svc, default_ns)
}

/// Wrapper around [`ClusterPort`] that fails closed with
/// `PortError::Conflict("leadership lost")` once `epoch` is revoked.
struct EpochGuardedClusterPort<'a, C> {
    inner: &'a mut C,
    epoch: &'a LeadershipEpoch,
}

impl<C: ClusterPort> EpochGuardedClusterPort<'_, C> {
    fn check(&self) -> Result<(), PortError> {
        if self.epoch.is_active() {
            Ok(())
        } else {
            Err(PortError::Conflict("leadership lost".into()))
        }
    }
}

impl<C: ClusterPort> ClusterPort for EpochGuardedClusterPort<'_, C> {
    fn now_secs(&self) -> u64 {
        self.inner.now_secs()
    }

    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
        self.check()?;
        self.inner.get_cupel(ns, name)
    }

    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError> {
        self.check()?;
        self.inner
            .patch_cupel_finalizers(ns, name, resource_version, finalizers)
    }

    fn update_cupel_status(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError> {
        self.check()?;
        self.inner
            .update_cupel_status(ns, name, resource_version, status)
    }

    fn inspect_target(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError> {
        self.check()?;
        self.inner.inspect_target(ns, target_ref)
    }

    fn target_workload_status(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<TargetWorkloadStatus, PortError> {
        self.check()?;
        self.inner.target_workload_status(ns, target_ref)
    }

    fn observation_frames(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
    ) -> Result<Vec<ObservationFrame>, PortError> {
        self.check()?;
        self.inner
            .observation_frames(ns, target_ref, footprint, since_ts)
    }

    fn observation_frames_with_quiet_period(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
        quiet_period_secs: u64,
    ) -> Result<Vec<ObservationFrame>, PortError> {
        self.check()?;
        self.inner.observation_frames_with_quiet_period(
            ns,
            target_ref,
            footprint,
            since_ts,
            quiet_period_secs,
        )
    }

    fn snapshot_cluster(
        &self,
        footprint: &DiscoveredFootprint,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError> {
        self.check()?;
        self.inner.snapshot_cluster(footprint, target_ns)
    }

    fn apply_target_fence(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        fence_plan_json: Option<&str>,
    ) -> Result<(), PortError> {
        self.check()?;
        self.inner.apply_target_fence(
            ns,
            target_ref,
            expected,
            pause_annotation,
            fenced_by,
            fence_plan_json,
        )
    }

    fn mark_target_scrub_completed(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError> {
        self.check()?;
        self.inner
            .mark_target_scrub_completed(ns, target_ref, fenced_by)
    }

    fn unfence_and_restart_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.check()?;
        self.inner.unfence_and_restart_target(
            ns,
            target_ref,
            pause_annotation,
            fenced_by,
            restart_token,
        )
    }

    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.check()?;
        self.inner
            .bounce_target_pods(ns, target_ref, expected, restart_token)
    }

    fn circuit_break_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        owner: &str,
        generation: i64,
        allow_scale_zero: bool,
    ) -> Result<(), PortError> {
        self.check()?;
        self.inner.circuit_break_target(
            ns,
            target_ref,
            expected,
            pause_annotation,
            owner,
            generation,
            allow_scale_zero,
        )
    }

    fn clear_circuit_breaker(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        expected_owner: &str,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.check()?;
        self.inner.clear_circuit_breaker(
            ns,
            target_ref,
            pause_annotation,
            expected_owner,
            restart_token,
        )
    }

    fn delete_object(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.check()?;
        self.inner
            .delete_object(target_ns, target_ref, guard, key, preconditions)
    }

    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.check()?;
        self.inner
            .strip_object_status(target_ns, target_ref, guard, key, rules, preconditions)
    }

    fn target_deployment(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<Option<Arc<Deployment>>, PortError> {
        self.check()?;
        self.inner.target_deployment(ns, target_ref)
    }

    fn crd_manifests_for_gvrs(
        &self,
        gvrs: &BTreeSet<GvrSelector>,
    ) -> Result<Vec<serde_json::Value>, PortError> {
        self.check()?;
        self.inner.crd_manifests_for_gvrs(gvrs)
    }
}

/// Wrapper around [`SandboxBackend`] that fails closed with
/// `SandboxError::Api("leadership lost")` once `epoch` is revoked.
struct EpochGuardedSandboxBackend<'a, S> {
    inner: &'a mut S,
    epoch: &'a LeadershipEpoch,
}

impl<S: SandboxBackend> EpochGuardedSandboxBackend<'_, S> {
    fn check(&self) -> Result<(), SandboxError> {
        if self.epoch.is_active() {
            Ok(())
        } else {
            Err(SandboxError::Api("leadership lost".into()))
        }
    }
}

impl<S: SandboxBackend> SandboxBackend for EpochGuardedSandboxBackend<'_, S> {
    fn ensure_sandbox(&mut self, req: SandboxRequest) -> Result<ActiveSandboxInfo, SandboxError> {
        self.check()?;
        self.inner.ensure_sandbox(req)
    }

    fn poll_sandbox(&self, assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
        self.check()?;
        self.inner.poll_sandbox(assay_id)
    }

    fn teardown_sandbox(&mut self, assay_id: &str) -> Result<(), SandboxError> {
        self.check()?;
        self.inner.teardown_sandbox(assay_id)
    }

    fn active_sandboxes(
        &self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<Vec<ActiveSandboxInfo>, SandboxError> {
        self.check()?;
        self.inner.active_sandboxes(cupel_ns, cupel_name)
    }

    fn cleanup_unusable_sandboxes(
        &mut self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<UnusableCleanupReport, SandboxError> {
        self.check()?;
        self.inner.cleanup_unusable_sandboxes(cupel_ns, cupel_name)
    }

    fn boot_seed(&self, assay_id: &str) -> Option<Arc<SanitizedSeed>> {
        if !self.epoch.is_active() {
            return None;
        }
        self.inner.boot_seed(assay_id)
    }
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
    epoch: LeadershipEpoch,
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

async fn reconcile_one<C, S>(
    obj: Arc<Cupel>,
    ctx: Arc<ControllerCtx<C, S>>,
) -> Result<Action, ReconcileTaskError>
where
    C: ClusterPort + Send + 'static,
    S: SandboxBackend + Send + 'static,
{
    let ns = obj.namespace().unwrap_or_default();
    let name = obj.name_any();

    if !ctx.epoch.is_active() {
        tracing::debug!(namespace = %ns, name = %name, "skipping reconcile after leadership loss");
        return Err(ReconcileTaskError("leadership lost".into()));
    }

    let lock_wait_started = Instant::now();
    let guard = Arc::clone(&ctx.ports).lock_owned().await;
    let lock_wait_elapsed = lock_wait_started.elapsed();
    ctx.metrics.record_lock_wait(lock_wait_elapsed);

    if !ctx.epoch.is_active() {
        tracing::debug!(namespace = %ns, name = %name, "aborting queued reconcile after leadership loss");
        return Err(ReconcileTaskError("leadership lost".into()));
    }

    let ns_clone = ns.clone();
    let name_clone = name.clone();
    let epoch_for_blocking = ctx.epoch.clone();
    let exec_started = Instant::now();
    let join_res = tokio::task::spawn_blocking(move || {
        if !epoch_for_blocking.is_active() {
            return Err(PortError::Conflict("leadership lost".into()));
        }
        let mut guard = guard;
        let ports = &mut *guard;
        let mut guarded_cluster = EpochGuardedClusterPort {
            inner: &mut ports.cluster,
            epoch: &epoch_for_blocking,
        };
        let mut guarded_sandboxes = EpochGuardedSandboxBackend {
            inner: &mut ports.sandboxes,
            epoch: &epoch_for_blocking,
        };
        reconcile_cupel(
            &ns_clone,
            &name_clone,
            &mut guarded_cluster,
            &mut guarded_sandboxes,
        )
    })
    .await;

    let elapsed = exec_started.elapsed();
    match join_res {
        Ok(Ok(outcome)) => {
            ctx.metrics.record_reconcile_success(outcome, elapsed);
            tracing::info!(
                namespace = %ns,
                name = %name,
                outcome = ?outcome,
                lock_wait_ms = u64::try_from(lock_wait_elapsed.as_millis()).unwrap_or(u64::MAX),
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
                lock_wait_ms = u64::try_from(lock_wait_elapsed.as_millis()).unwrap_or(u64::MAX),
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
}

async fn wait_and_mark_ready(
    store: kube::runtime::reflector::Store<Cupel>,
    metrics: Arc<RuntimeMetrics>,
    epoch: LeadershipEpoch,
    stop_rx: watch::Receiver<bool>,
) {
    if *stop_rx.borrow() || !epoch.is_active() {
        return;
    }
    let ready_fut = store.wait_until_ready();
    let stop_fut = wait_for_true(stop_rx.clone());
    pin_mut!(ready_fut, stop_fut);
    match future::select(ready_fut, stop_fut).await {
        Either::Left((Ok(()), _)) => {
            if !*stop_rx.borrow() && epoch.is_active() {
                metrics.set_ready(true);
                if *stop_rx.borrow() || !epoch.is_active() {
                    metrics.set_ready(false);
                } else {
                    tracing::info!("initial Cupel store sync complete; controller ready");
                }
            }
        }
        Either::Left((Err(_), _)) | Either::Right(_) => {}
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
    let cupel_api: Api<Cupel> = match namespace.as_deref().map(str::trim) {
        Some(ns) => Api::namespaced(client, ns),
        None => Api::all(client),
    };

    let rt_config = kube::runtime::Config::default().concurrency(concurrency);
    // `Controller::new` creates the reflector store + watcher + `StreamBackoff`
    // without requiring the unstable `unstable-runtime-stream-control` feature.
    // `store.wait_until_ready()` resolves strictly on `watcher::Event::InitDone`
    // (including empty `items: []` lists).
    let ready_stop_rx = stop_rx.clone();
    let controller = Controller::new(cupel_api, watcher::Config::default())
        .with_config(rt_config)
        .graceful_shutdown_on(wait_for_true(stop_rx));
    let store = controller.store();

    let ready_metrics = Arc::clone(&ctx.metrics);
    let ready_epoch = ctx.epoch.clone();
    let ready_task = tokio::spawn(wait_and_mark_ready(
        store,
        ready_metrics,
        ready_epoch,
        ready_stop_rx,
    ));

    let metrics_on_exit = Arc::clone(&ctx.metrics);
    let stream = controller.run(
        reconcile_one,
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

    ready_task.abort();
    let _ = ready_task.await;
    metrics_on_exit.set_ready(false);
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
    run_controller_inner(
        config,
        client,
        ports,
        ActiveEpochSlot::new(),
        shutdown,
        None,
    )
    .await
}

/// Runs the live controller using the provided [`ClusterPort`] and
/// [`SandboxBackend`] implementations until `shutdown` resolves, sending the
/// bound HTTP probe/metrics socket address on `bound_addr_tx` once the
/// listener is ready.
pub async fn run_controller_with_ports_and_bound_addr<C, S>(
    config: RuntimeConfig,
    client: kube::Client,
    ports: RuntimePorts<C, S>,
    shutdown: impl Future<Output = ()> + Send + Sync + 'static,
    bound_addr_tx: oneshot::Sender<SocketAddr>,
) -> Result<(), RuntimeError>
where
    C: ClusterPort + Send + 'static,
    S: SandboxBackend + Send + 'static,
{
    run_controller_inner(
        config,
        client,
        ports,
        ActiveEpochSlot::new(),
        shutdown,
        Some(bound_addr_tx),
    )
    .await
}

async fn run_controller_inner<C, S>(
    config: RuntimeConfig,
    client: kube::Client,
    ports: RuntimePorts<C, S>,
    epoch_slot: ActiveEpochSlot,
    shutdown: impl Future<Output = ()> + Send + Sync + 'static,
    bound_addr_tx: Option<oneshot::Sender<SocketAddr>>,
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
    let local_addr = http_server.local_addr();
    if let Some(tx) = bound_addr_tx {
        let _ = tx.send(local_addr);
    }
    metrics.set_live(true);
    metrics.set_ready(false);
    tracing::info!(addr = %local_addr, "started HTTP probe and metrics server");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });

    let shared_ports = Arc::new(Mutex::new(ports));
    let mut exit_err: Option<RuntimeError> = None;

    if !config.leader_elect {
        let epoch_token = LeadershipEpoch::new();
        epoch_slot.set(epoch_token.clone());
        let epoch_ctx = Arc::new(ControllerCtx {
            ports: shared_ports,
            metrics: Arc::clone(&metrics),
            error_requeue_secs: config.error_requeue_secs,
            epoch: epoch_token,
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut epoch = tokio::spawn(run_controller_epoch(
            client,
            config.namespace,
            config.concurrency,
            epoch_ctx,
            stop_rx,
        ));
        let epoch_exited = {
            let shut_fut = wait_for_true(shutdown_rx);
            pin_mut!(shut_fut);
            match future::select(shut_fut, &mut epoch).await {
                Either::Left(_) => false,
                Either::Right((join_res, _)) => {
                    metrics.set_ready(false);
                    match join_res {
                        Ok(()) => {
                            tracing::error!("controller epoch exited unexpectedly");
                            exit_err = Some(RuntimeError::Controller(
                                "controller epoch exited unexpectedly".into(),
                            ));
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "controller epoch task failed");
                            exit_err = Some(RuntimeError::Controller(err.to_string()));
                        }
                    }
                    true
                }
            }
        };
        let _ = stop_tx.send(true);
        metrics.set_ready(false);
        if !epoch_exited {
            let _ = epoch.await;
        }
        epoch_slot.revoke_and_clear();
    } else {
        let elector =
            LeaseElector::new(client.clone(), config.leader).with_epoch_slot(epoch_slot.clone());
        let leader_rx = elector.subscribe();
        let lease_healthy_rx = elector.subscribe_lease_healthy();
        let (elector_stop_tx, elector_stop_rx) = watch::channel(false);
        let elector_task = tokio::spawn(elector.run(elector_stop_rx));

        run_leader_supervisor(
            leader_rx,
            lease_healthy_rx,
            epoch_slot.clone(),
            shutdown_rx,
            client.clone(),
            config.namespace.clone(),
            config.concurrency,
            shared_ports,
            Arc::clone(&metrics),
            config.error_requeue_secs,
        )
        .await;

        let _ = elector_stop_tx.send(true);
        let _ = elector_task.await;
        epoch_slot.revoke_and_clear();
    }

    metrics.set_ready(false);
    metrics.set_live(false);
    http_server.shutdown().await;
    shutdown_task.abort();
    match exit_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_leader_supervisor<C, S>(
    mut leader_rx: watch::Receiver<bool>,
    mut lease_healthy_rx: watch::Receiver<bool>,
    epoch_slot: ActiveEpochSlot,
    mut shutdown_rx: watch::Receiver<bool>,
    client: kube::Client,
    namespace: Option<String>,
    concurrency: u16,
    shared_ports: Arc<Mutex<RuntimePorts<C, S>>>,
    metrics: Arc<RuntimeMetrics>,
    error_requeue_secs: u64,
) where
    C: ClusterPort + Send + 'static,
    S: SandboxBackend + Send + 'static,
{
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if *leader_rx.borrow_and_update() {
            let epoch_token = LeadershipEpoch::new();
            epoch_slot.set(epoch_token.clone());
            if !epoch_token.is_active() || !*leader_rx.borrow() {
                epoch_token.revoke();
                epoch_slot.revoke_and_clear();
                continue;
            }
            let epoch_ctx = Arc::new(ControllerCtx {
                ports: Arc::clone(&shared_ports),
                metrics: Arc::clone(&metrics),
                error_requeue_secs,
                epoch: epoch_token.clone(),
            });
            metrics.set_leader_elected(true);
            metrics.set_ready(false);
            let (epoch_stop_tx, epoch_stop_rx) = watch::channel(false);
            let mut epoch = tokio::spawn(run_controller_epoch(
                client.clone(),
                namespace.clone(),
                concurrency,
                epoch_ctx,
                epoch_stop_rx,
            ));

            // Wait until process shutdown, loss of leadership, or unexpected epoch exit.
            let mut should_exit = false;
            let mut epoch_already_done = false;
            loop {
                if *shutdown_rx.borrow() {
                    should_exit = true;
                    break;
                }
                if !epoch_token.is_active() || !*leader_rx.borrow() {
                    epoch_token.revoke();
                    epoch_slot.revoke_and_clear();
                    break;
                }
                let shut_fut = shutdown_rx.changed();
                let lead_fut = leader_rx.changed();
                pin_mut!(shut_fut, lead_fut);
                let sig_fut = future::select(shut_fut, lead_fut);
                pin_mut!(sig_fut);
                match future::select(sig_fut, &mut epoch).await {
                    Either::Left((Either::Left(_), _)) => {
                        should_exit = true;
                        break;
                    }
                    Either::Left((Either::Right((changed, _)), _)) => {
                        if changed.is_err() {
                            epoch_token.revoke();
                            epoch_slot.revoke_and_clear();
                            should_exit = true;
                            break;
                        }
                    }
                    Either::Right((join_res, _)) => {
                        epoch_already_done = true;
                        epoch_token.revoke();
                        epoch_slot.revoke_and_clear();
                        metrics.set_ready(false);
                        metrics.set_leader_elected(false);
                        match join_res {
                            Ok(()) => {
                                tracing::error!("leader controller epoch exited unexpectedly");
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "leader controller epoch task failed");
                            }
                        }
                        break;
                    }
                }
            }

            let _ = epoch_stop_tx.send(true);
            metrics.set_ready(false);
            metrics.set_leader_elected(false);
            if !epoch_already_done {
                let mut leader_lost_during_drain = !epoch_token.is_active() || !*leader_rx.borrow();
                if leader_lost_during_drain {
                    epoch_token.revoke();
                    epoch_slot.revoke_and_clear();
                }
                loop {
                    if leader_lost_during_drain {
                        let _ = epoch.await;
                        break;
                    }
                    let changed = {
                        let lead_fut = leader_rx.changed();
                        pin_mut!(lead_fut);
                        match future::select(lead_fut, &mut epoch).await {
                            Either::Left((res, _)) => Some(res),
                            Either::Right(_) => None,
                        }
                    };
                    match changed {
                        Some(res) => {
                            if res.is_err() || !epoch_token.is_active() || !*leader_rx.borrow() {
                                epoch_token.revoke();
                                epoch_slot.revoke_and_clear();
                                leader_lost_during_drain = true;
                            }
                        }
                        None => break,
                    }
                }
            }
            epoch_slot.revoke_and_clear();
            if should_exit {
                break;
            }
            if epoch_already_done {
                let shut_fut = shutdown_rx.changed();
                let delay_fut = tokio::time::sleep(Duration::from_secs(1));
                pin_mut!(shut_fut, delay_fut);
                if matches!(future::select(shut_fut, delay_fut).await, Either::Left(_)) {
                    break;
                }
            }
        } else {
            metrics.set_leader_elected(false);
            metrics.set_ready(*lease_healthy_rx.borrow_and_update());
            let shut_fut = shutdown_rx.changed();
            let lead_fut = leader_rx.changed();
            let health_fut = lease_healthy_rx.changed();
            pin_mut!(shut_fut, lead_fut, health_fut);
            let sig_fut = future::select(shut_fut, lead_fut);
            pin_mut!(sig_fut);
            match future::select(sig_fut, health_fut).await {
                Either::Left((Either::Left(_), _)) => break,
                Either::Left((Either::Right((changed, _)), _)) => {
                    if changed.is_err() {
                        break;
                    }
                }
                Either::Right((changed, _)) => {
                    if changed.is_err() {
                        metrics.set_ready(false);
                        break;
                    }
                }
            }
        }
    }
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
    let epoch_slot = ActiveEpochSlot::new();
    let guarded_client = epoch_guarded_kube_client(client.clone(), epoch_slot.clone());
    let cluster = KubeClusterPort::new(
        guarded_client.clone(),
        handle.clone(),
        KubeClusterPortConfig {
            max_observation_frames: config.max_observation_frames,
            max_observation_scopes: config.max_observation_scopes,
        },
    );
    let sandboxes = KubeSandboxBackend::new(
        guarded_client,
        handle,
        KubeSandboxConfig {
            controller_namespace: config.controller_namespace.clone(),
            egress_canary: config.egress_canary.clone(),
        },
    );
    run_controller_inner(
        config,
        client,
        RuntimePorts { cluster, sandboxes },
        epoch_slot,
        shutdown,
        None,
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
        assert_eq!(cfg.concurrency, 1);
        assert!(cfg.validate().is_ok());

        let mut bad = cfg.clone();
        bad.namespace = Some("".into());
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.namespace = Some("   ".into());
        assert!(bad.validate().is_err());

        bad = cfg.clone();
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

    struct BlockingClusterPort {
        inner: InMemoryCluster,
        a_entered: Arc<std::sync::mpsc::Sender<()>>,
        release_a: Arc<std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
        b_entered: Arc<AtomicBool>,
        mutations_after_revoke: Arc<AtomicUsize>,
        revoked_flag: Arc<AtomicBool>,
    }

    impl BlockingClusterPort {
        fn record_mutation(&self) {
            if self.revoked_flag.load(Ordering::Acquire) {
                self.mutations_after_revoke.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    impl ClusterPort for BlockingClusterPort {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }

        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            if name == "cupel-a" {
                let _ = self.a_entered.send(());
                if let Some(rx) = self.release_a.lock().expect("lock").take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            } else if name == "cupel-b" {
                self.b_entered.store(true, Ordering::SeqCst);
            }
            self.inner.get_cupel(ns, name)
        }

        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            finalizers: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.record_mutation();
            self.inner.patch_cupel_finalizers(ns, name, rv, finalizers)
        }

        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            status: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.record_mutation();
            self.inner.update_cupel_status(ns, name, rv, status)
        }

        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }

        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }

        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }

        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }

        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause_annotation: &str,
            fenced_by: Option<&str>,
            fence_plan_json: Option<&str>,
        ) -> Result<(), PortError> {
            self.record_mutation();
            self.inner.apply_target_fence(
                ns,
                target_ref,
                expected,
                pause_annotation,
                fenced_by,
                fence_plan_json,
            )
        }

        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            fenced_by: Option<&str>,
        ) -> Result<(), PortError> {
            self.record_mutation();
            self.inner
                .mark_target_scrub_completed(ns, target_ref, fenced_by)
        }

        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause_annotation: &str,
            fenced_by: Option<&str>,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.record_mutation();
            self.inner.unfence_and_restart_target(
                ns,
                target_ref,
                pause_annotation,
                fenced_by,
                restart_token,
            )
        }

        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.record_mutation();
            self.inner
                .bounce_target_pods(ns, target_ref, expected, restart_token)
        }

        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause_annotation: &str,
            owner: &str,
            generation: i64,
            allow_scale_zero: bool,
        ) -> Result<(), PortError> {
            self.record_mutation();
            self.inner.circuit_break_target(
                ns,
                target_ref,
                expected,
                pause_annotation,
                owner,
                generation,
                allow_scale_zero,
            )
        }

        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause_annotation: &str,
            expected_owner: &str,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.record_mutation();
            self.inner.clear_circuit_breaker(
                ns,
                target_ref,
                pause_annotation,
                expected_owner,
                restart_token,
            )
        }

        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &ScrubTargetGuard,
            key: &ObjectKey,
            preconditions: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.record_mutation();
            self.inner
                .delete_object(target_ns, target_ref, guard, key, preconditions)
        }

        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            preconditions: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.record_mutation();
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, preconditions)
        }
    }

    fn make_cupel(name: &str) -> Cupel {
        serde_json::from_value(json!({
            "apiVersion": "cupeler.org/v1alpha1",
            "kind": "Cupel",
            "metadata": {
                "name": name,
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
        }))
        .expect("cupel")
    }

    #[test]
    fn leadership_epoch_revoke_stops_queued_and_in_flight_mutating_work() {
        run_async(async {
            let cupel_a = make_cupel("cupel-a");
            let cupel_b = make_cupel("cupel-b");
            let mut inner = InMemoryCluster::default();
            inner.upsert_cupel(cupel_a.clone());
            inner.upsert_cupel(cupel_b.clone());

            let (a_entered_tx, a_entered_rx) = std::sync::mpsc::channel();
            let (release_a_tx, release_a_rx) = std::sync::mpsc::channel();
            let b_entered = Arc::new(AtomicBool::new(false));
            let mutations_after_revoke = Arc::new(AtomicUsize::new(0));
            let revoked_flag = Arc::new(AtomicBool::new(false));

            let cluster = BlockingClusterPort {
                inner,
                a_entered: Arc::new(a_entered_tx),
                release_a: Arc::new(std::sync::Mutex::new(Some(release_a_rx))),
                b_entered: Arc::clone(&b_entered),
                mutations_after_revoke: Arc::clone(&mutations_after_revoke),
                revoked_flag: Arc::clone(&revoked_flag),
            };
            let sandboxes = InMemorySandboxBackend::default();
            let epoch = LeadershipEpoch::new();
            let metrics = Arc::new(RuntimeMetrics::new());

            let ctx = Arc::new(ControllerCtx {
                ports: Arc::new(Mutex::new(RuntimePorts { cluster, sandboxes })),
                metrics: Arc::clone(&metrics),
                error_requeue_secs: 1,
                epoch: epoch.clone(),
            });

            // Start reconcile A (blocks inside get_cupel holding the ports mutex).
            let task_a = tokio::spawn(reconcile_one(Arc::new(cupel_a), Arc::clone(&ctx)));
            tokio::task::spawn_blocking(move || {
                a_entered_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("A should enter ClusterPort");
            })
            .await
            .expect("wait A");

            // Queue reconcile B waiting on the mutex (simulating concurrency = 2).
            let task_b = tokio::spawn(reconcile_one(Arc::new(cupel_b), Arc::clone(&ctx)));
            tokio::time::sleep(Duration::from_millis(50)).await;

            // Simulate leadership loss: revoke epoch BEFORE unblocking A.
            revoked_flag.store(true, Ordering::Release);
            epoch.revoke();
            let _ = release_a_tx.send(());

            let res_a = task_a.await.expect("join A");
            let res_b = task_b.await.expect("join B");
            assert!(
                res_a
                    .expect_err("A should fail after revoke")
                    .to_string()
                    .contains("leadership lost")
            );
            assert!(
                res_b
                    .expect_err("B should fail after revoke")
                    .to_string()
                    .contains("leadership lost")
            );
            assert!(
                !b_entered.load(Ordering::SeqCst),
                "queued reconcile B must NEVER enter ClusterPort after epoch revoke"
            );
            assert_eq!(
                mutations_after_revoke.load(Ordering::SeqCst),
                0,
                "in-flight reconcile A must issue ZERO mutating writes after epoch revoke"
            );
            assert!(
                metrics
                    .render_prometheus()
                    .contains("cupeler_last_lock_wait_ms "),
                "metrics must expose cupeler_last_lock_wait_ms"
            );
        });
    }

    #[test]
    fn epoch_guards_fail_closed_on_revoked_methods() {
        let mut inner_cluster = InMemoryCluster::default();
        let mut inner_sandboxes = InMemorySandboxBackend::default();
        let epoch = LeadershipEpoch::new();
        epoch.revoke();

        let target_ref = TargetRef {
            api_version: "apps/v1".into(),
            kind: "Deployment".into(),
            name: "op".into(),
            namespace: Some("default".into()),
        };
        let rev = TargetExpectedRevision::new("uid-1", 1);
        let guard = ScrubTargetGuard {
            expected: rev.clone(),
            fenced_by: "default/c".into(),
            assay_id: None,
        };
        let key = ObjectKey {
            gvr: GvrSelector {
                group: "".into(),
                version: "v1".into(),
                resource: "configmaps".into(),
            },
            namespace: Some("default".into()),
            name: "cm".into(),
        };
        let fp = DiscoveredFootprint::default();

        let mut c = EpochGuardedClusterPort {
            inner: &mut inner_cluster,
            epoch: &epoch,
        };
        assert!(matches!(
            c.get_cupel("default", "c"),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.patch_cupel_finalizers("default", "c", None, vec![]),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.update_cupel_status("default", "c", None, CupelStatus::default()),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.inspect_target("default", &target_ref),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.target_workload_status("default", &target_ref),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.observation_frames("default", &target_ref, &fp, None),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.observation_frames_with_quiet_period("default", &target_ref, &fp, None, 30),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.snapshot_cluster(&fp, "default"),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.apply_target_fence("default", &target_ref, &rev, "p", None, None),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.mark_target_scrub_completed("default", &target_ref, None),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.unfence_and_restart_target("default", &target_ref, "p", None, "r"),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.bounce_target_pods("default", &target_ref, &rev, "r"),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.circuit_break_target("default", &target_ref, &rev, "p", "o", 1, false),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.clear_circuit_breaker("default", &target_ref, "p", "o", "r"),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.delete_object(
                "default",
                &target_ref,
                &guard,
                &key,
                &ObjectPreconditions::default()
            ),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.strip_object_status(
                "default",
                &target_ref,
                &guard,
                &key,
                &[],
                &ObjectPreconditions::default()
            ),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.target_deployment("default", &target_ref),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            c.crd_manifests_for_gvrs(&BTreeSet::new()),
            Err(PortError::Conflict(_))
        ));

        let mut s = EpochGuardedSandboxBackend {
            inner: &mut inner_sandboxes,
            epoch: &epoch,
        };
        let req = SandboxRequest {
            assay_id: "a".into(),
            run_seq: 1,
            sandbox_namespace: "cupeler-assay-a".into(),
            cupel_ns: "default".into(),
            cupel_name: "c".into(),
            started_generation: 1,
            target_uid: "uid-1".into(),
            target_generation: 1,
            snapshot_digest: "d".into(),
            seed: Arc::new(SanitizedSeed::default()),
            observable_gvrs: BTreeSet::new(),
            images: cupeler_types::SandboxImages::default(),
            pod_overrides: cupeler_types::PodOverrides::default(),
            target_deployment: None,
            crds: Vec::new(),
            oracle_quiet_period_secs: 1,
            max_settle_timeout_secs: 5,
        };
        assert!(matches!(s.ensure_sandbox(req), Err(SandboxError::Api(_))));
        assert!(matches!(s.poll_sandbox("a"), Err(SandboxError::Api(_))));
        assert!(matches!(s.teardown_sandbox("a"), Err(SandboxError::Api(_))));
        assert!(matches!(
            s.active_sandboxes("default", "c"),
            Err(SandboxError::Api(_))
        ));
        assert!(matches!(
            s.cleanup_unusable_sandboxes("default", "c"),
            Err(SandboxError::Api(_))
        ));
        assert!(s.boot_seed("a").is_none());
    }

    async fn http_get(addr: SocketAddr, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut out = String::new();
        stream.read_to_string(&mut out).await.expect("read");
        out
    }

    #[test]
    fn readyz_gated_on_initial_cupel_store_sync_including_empty_list() {
        run_async(async {
            use http_body_util::BodyExt;
            use std::sync::Mutex as StdMutex;

            #[derive(Default)]
            struct Shared {
                lease: Option<serde_json::Value>,
                next_rv: u64,
                allow_cupels: bool,
                cupel_list_attempts: usize,
            }

            let shared = Arc::new(StdMutex::new(Shared {
                lease: None,
                next_rv: 1,
                allow_cupels: false,
                cupel_list_attempts: 0,
            }));

            let svc = service_fn({
                let shared = Arc::clone(&shared);
                move |req: Request<Body>| {
                    let shared = Arc::clone(&shared);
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

                        let allow = {
                            let mut st = shared.lock().expect("lock");
                            st.cupel_list_attempts += 1;
                            st.allow_cupels
                        };
                        if !allow {
                            return Ok(Response::builder()
                                .status(StatusCode::FORBIDDEN)
                                .header("content-type", "application/json")
                                .body(Body::from(Bytes::from(
                                    json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "Forbidden",
                                        "message": "cupels.cupeler.org is forbidden",
                                        "code": 403
                                    })
                                    .to_string(),
                                )))
                                .expect("resp"));
                        }

                        let body = json!({
                            "apiVersion": "cupeler.org/v1alpha1",
                            "kind": "CupelList",
                            "metadata": { "resourceVersion": "2" },
                            "items": []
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
            let cfg = RuntimeConfig {
                namespace: Some("default".into()),
                leader_elect: true,
                leader: LeaderConfig {
                    lease_name: "cupeler-leader".into(),
                    lease_namespace: "cupeler-system".into(),
                    identity: "test-pod-ready".into(),
                    lease_duration_secs: 15,
                    renew_deadline_secs: 10,
                    retry_period_secs: 1,
                },
                metrics_bind_addr: "127.0.0.1:0".parse().expect("addr"),
                concurrency: 1,
                error_requeue_secs: 1,
                ..RuntimeConfig::default()
            };

            let (addr_tx, addr_rx) = oneshot::channel();
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let task = tokio::spawn(run_controller_inner(
                cfg,
                client,
                RuntimePorts {
                    cluster: InMemoryCluster::default(),
                    sandboxes: InMemorySandboxBackend::default(),
                },
                ActiveEpochSlot::new(),
                async move {
                    let _ = stop_rx.await;
                },
                Some(addr_tx),
            ));

            let addr = addr_rx.await.expect("http addr");

            // Wait until lease is held AND initial 403 GET .../cupels has been attempted.
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let ready_to_check = {
                        let st = shared.lock().expect("lock");
                        st.lease.is_some() && st.cupel_list_attempts >= 1
                    };
                    if ready_to_check {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("lease acquired and initial cupel list attempted");

            // /healthz MUST be 200 while /readyz MUST stay 503 after 403 Forbidden.
            let health = http_get(addr, "/healthz").await;
            assert!(health.starts_with("HTTP/1.1 200 OK\r\n"), "got: {health}");
            let ready_before = http_get(addr, "/readyz").await;
            assert!(
                ready_before.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "readyz must stay 503 while initial Cupel list returns 403, got: {ready_before}"
            );

            // Flip mock to return 200 OK with empty items: []; /readyz MUST flip to 200.
            shared.lock().expect("lock").allow_cupels = true;
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let resp = http_get(addr, "/readyz").await;
                    if resp.starts_with("HTTP/1.1 200 OK\r\n") {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("readyz should flip to 200 after empty InitDone list");

            let _ = stop_tx.send(());
            assert!(task.await.expect("join").is_ok());
        });
    }

    #[test]
    fn standby_readyz_reflects_lease_api_health_with_leader_elected_zero() {
        run_async(async {
            use k8s_openapi::jiff::Timestamp;
            use std::sync::Mutex as StdMutex;

            struct Shared {
                fail_lease_get: bool,
                get_attempts: usize,
            }

            let shared = Arc::new(StdMutex::new(Shared {
                fail_lease_get: true,
                get_attempts: 0,
            }));
            let now_rfc3339 = Timestamp::now().to_string();
            let peer_lease = json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {
                    "name": "cupeler-leader",
                    "namespace": "cupeler-system",
                    "resourceVersion": "42"
                },
                "spec": {
                    "holderIdentity": "active-leader-pod",
                    "leaseDurationSeconds": 15,
                    "acquireTime": now_rfc3339,
                    "renewTime": now_rfc3339,
                    "leaseTransitions": 1
                }
            });

            let svc = service_fn({
                let shared = Arc::clone(&shared);
                move |req: Request<Body>| {
                    let shared = Arc::clone(&shared);
                    let peer_lease = peer_lease.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        if path.contains("/leases") {
                            let fail = {
                                let mut st = shared.lock().expect("lock");
                                st.get_attempts += 1;
                                st.fail_lease_get
                            };
                            if fail {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                                        .header("content-type", "application/json")
                                        .body(Body::from(Bytes::from(
                                            json!({
                                                "kind": "Status",
                                                "apiVersion": "v1",
                                                "status": "Failure",
                                                "reason": "InternalError",
                                                "message": "apiserver unavailable",
                                                "code": 500
                                            })
                                            .to_string(),
                                        )))
                                        .expect("resp"),
                                );
                            }
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Body::from(Bytes::from(peer_lease.to_string())))
                                .expect("resp"));
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::from(Bytes::new()))
                            .expect("resp"))
                    }
                }
            });

            let client = kube::Client::new(svc, "default");
            let cfg = RuntimeConfig {
                namespace: Some("default".into()),
                leader_elect: true,
                leader: LeaderConfig {
                    lease_name: "cupeler-leader".into(),
                    lease_namespace: "cupeler-system".into(),
                    identity: "standby-pod".into(),
                    lease_duration_secs: 15,
                    renew_deadline_secs: 10,
                    retry_period_secs: 1,
                },
                metrics_bind_addr: "127.0.0.1:0".parse().expect("addr"),
                concurrency: 1,
                error_requeue_secs: 1,
                ..RuntimeConfig::default()
            };

            let (addr_tx, addr_rx) = oneshot::channel();
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let task = tokio::spawn(run_controller_inner(
                cfg,
                client,
                RuntimePorts {
                    cluster: InMemoryCluster::default(),
                    sandboxes: InMemorySandboxBackend::default(),
                },
                ActiveEpochSlot::new(),
                async move {
                    let _ = stop_rx.await;
                },
                Some(addr_tx),
            ));

            let addr = addr_rx.await.expect("http addr");

            // Wait for at least one failing Lease GET.
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if shared.lock().expect("lock").get_attempts >= 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("standby should poll lease");

            // While Lease GET fails, standby /readyz MUST stay 503.
            let ready_err = http_get(addr, "/readyz").await;
            assert!(
                ready_err.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "standby /readyz must stay 503 on Lease GET error, got: {ready_err}"
            );

            // Allow Lease GET to succeed (active peer holds Lease).
            shared.lock().expect("lock").fail_lease_get = false;
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let resp = http_get(addr, "/readyz").await;
                    if resp.starts_with("HTTP/1.1 200 OK\r\n") {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("standby /readyz should flip to 200 once Lease GET succeeds");

            let metrics = http_get(addr, "/metrics").await;
            assert!(
                metrics.contains("cupeler_leader_elected 0"),
                "standby must report cupeler_leader_elected 0, got: {metrics}"
            );
            assert!(
                metrics.contains("cupeler_ready 1"),
                "healthy standby must report cupeler_ready 1, got: {metrics}"
            );

            // Injecting Lease GET failure flips standby /readyz back to 503.
            shared.lock().expect("lock").fail_lease_get = true;
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let resp = http_get(addr, "/readyz").await;
                    if resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n") {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("standby /readyz should flip back to 503 on Lease GET error");

            let _ = stop_tx.send(());
            assert!(task.await.expect("join").is_ok());
        });
    }

    #[test]
    fn shutdown_drain_steps_down_on_lease_loss_and_blocks_mutations() {
        run_async(async {
            use http_body_util::BodyExt;
            use std::sync::Mutex as StdMutex;

            #[derive(Default)]
            struct Shared {
                lease: Option<serde_json::Value>,
                next_rv: u64,
            }

            let shared = Arc::new(StdMutex::new(Shared {
                lease: None,
                next_rv: 1,
            }));

            let cupel_a = make_cupel("cupel-a");
            let cupel_json = serde_json::to_value(&cupel_a).expect("cupel json");

            let svc = service_fn({
                let shared = Arc::clone(&shared);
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
                                    if st.lease.is_some() {
                                        return Ok(Response::builder()
                                            .status(StatusCode::CONFLICT)
                                            .header("content-type", "application/json")
                                            .body(Body::from(Bytes::from(
                                                json!({
                                                    "kind": "Status",
                                                    "apiVersion": "v1",
                                                    "status": "Failure",
                                                    "reason": "AlreadyExists",
                                                    "message": "AlreadyExists",
                                                    "code": 409
                                                })
                                                .to_string(),
                                            )))
                                            .expect("resp"));
                                    }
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
                                    let req_rv = doc["metadata"]["resourceVersion"].as_str();
                                    let cur_rv = st
                                        .lease
                                        .as_ref()
                                        .and_then(|l| l["metadata"]["resourceVersion"].as_str());
                                    if st.lease.is_none() || req_rv != cur_rv {
                                        return Ok(Response::builder()
                                            .status(StatusCode::CONFLICT)
                                            .header("content-type", "application/json")
                                            .body(Body::from(Bytes::from(
                                                json!({
                                                    "kind": "Status",
                                                    "apiVersion": "v1",
                                                    "status": "Failure",
                                                    "reason": "Conflict",
                                                    "message": "Conflict",
                                                    "code": 409
                                                })
                                                .to_string(),
                                            )))
                                            .expect("resp"));
                                    }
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
            let mut inner = InMemoryCluster::default();
            inner.upsert_cupel(cupel_a);

            let (a_entered_tx, a_entered_rx) = std::sync::mpsc::channel();
            let (release_a_tx, release_a_rx) = std::sync::mpsc::channel();
            let b_entered = Arc::new(AtomicBool::new(false));
            let mutations_after_revoke = Arc::new(AtomicUsize::new(0));
            let revoked_flag = Arc::new(AtomicBool::new(false));

            let cluster = BlockingClusterPort {
                inner,
                a_entered: Arc::new(a_entered_tx),
                release_a: Arc::new(std::sync::Mutex::new(Some(release_a_rx))),
                b_entered,
                mutations_after_revoke: Arc::clone(&mutations_after_revoke),
                revoked_flag: Arc::clone(&revoked_flag),
            };
            let sandboxes = InMemorySandboxBackend::default();
            let epoch_slot = ActiveEpochSlot::new();

            let cfg = RuntimeConfig {
                namespace: Some("default".into()),
                leader_elect: true,
                leader: LeaderConfig {
                    lease_name: "cupeler-leader".into(),
                    lease_namespace: "cupeler-system".into(),
                    identity: "drain-pod-a".into(),
                    lease_duration_secs: 3,
                    renew_deadline_secs: 2,
                    retry_period_secs: 1,
                },
                metrics_bind_addr: "127.0.0.1:0".parse().expect("addr"),
                concurrency: 1,
                error_requeue_secs: 1,
                ..RuntimeConfig::default()
            };

            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            let task = tokio::spawn(run_controller_inner(
                cfg,
                client,
                RuntimePorts { cluster, sandboxes },
                epoch_slot.clone(),
                async move {
                    let _ = shutdown_rx.await;
                },
                None,
            ));

            // Wait until the controller acquires leadership and enters the blocking read port call.
            tokio::task::spawn_blocking(move || {
                a_entered_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("controller must enter blocking get_cupel");
            })
            .await
            .expect("wait get_cupel");
            assert!(epoch_slot.is_active(), "epoch must be active while leader");

            // 1. Signal shutdown FIRST while the blocking read is in-flight.
            let _ = shutdown_tx.send(());
            tokio::time::sleep(Duration::from_millis(50)).await;

            // 2. Steal the Lease to a peer holder so the running elector steps down on its own
            //    (do NOT call epoch.revoke() manually).
            {
                let mut st = shared.lock().expect("lock");
                let rv = st.next_rv.to_string();
                st.next_rv += 1;
                if let Some(ref mut lease) = st.lease {
                    lease["metadata"]["resourceVersion"] = json!(rv);
                    lease["spec"]["holderIdentity"] = json!("peer-takeover");
                    lease["spec"]["leaseTransitions"] = json!(1);
                }
            }

            // 3. Wait for the running elector to step down and clear epoch_slot during drain.
            tokio::time::timeout(Duration::from_secs(5), async {
                while epoch_slot.is_active() {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("running elector must revoke epoch_slot during shutdown drain");

            // 4. Mark revoked and unblock the in-flight read; assert ZERO mutations occur afterward.
            revoked_flag.store(true, Ordering::Release);
            let _ = release_a_tx.send(());

            assert!(task.await.expect("join").is_ok());
            assert_eq!(
                mutations_after_revoke.load(Ordering::SeqCst),
                0,
                "zero mutations may occur after lease loss during shutdown drain"
            );
            assert_eq!(
                shared
                    .lock()
                    .expect("lock")
                    .lease
                    .as_ref()
                    .and_then(|l| l["spec"]["holderIdentity"].as_str()),
                Some("peer-takeover"),
                "stepped-down controller must not overwrite peer holder lease"
            );
        });
    }

    #[test]
    fn kube_cluster_port_aborts_patch_when_epoch_revoked_mid_flight() {
        run_async(async {
            let (get_entered_tx, get_entered_rx) = tokio::sync::oneshot::channel();
            let (release_get_tx, release_get_rx) = tokio::sync::oneshot::channel();
            let get_entered_tx = Arc::new(std::sync::Mutex::new(Some(get_entered_tx)));
            let release_get_rx = Arc::new(tokio::sync::Mutex::new(Some(release_get_rx)));
            let patch_count = Arc::new(AtomicUsize::new(0));

            let svc = service_fn({
                let get_entered_tx = Arc::clone(&get_entered_tx);
                let release_get_rx = Arc::clone(&release_get_rx);
                let patch_count = Arc::clone(&patch_count);
                move |req: Request<Body>| {
                    let get_entered_tx = Arc::clone(&get_entered_tx);
                    let release_get_rx = Arc::clone(&release_get_rx);
                    let patch_count = Arc::clone(&patch_count);
                    async move {
                        let method = req.method().clone();
                        if method == http::Method::PATCH {
                            patch_count.fetch_add(1, Ordering::SeqCst);
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Body::from(Bytes::from("{}")))
                                    .expect("resp"),
                            );
                        }
                        if method == http::Method::GET
                            && let Some(tx) = get_entered_tx.lock().expect("lock").take()
                        {
                            let _ = tx.send(());
                        }
                        let rx = release_get_rx.lock().await.take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                        let dep = json!({
                            "apiVersion": "apps/v1",
                            "kind": "Deployment",
                            "metadata": {
                                "name": "op",
                                "namespace": "default",
                                "uid": "uid-1",
                                "generation": 1,
                                "resourceVersion": "42"
                            },
                            "spec": {
                                "replicas": 1,
                                "selector": { "matchLabels": { "app": "op" } },
                                "template": {
                                    "metadata": { "labels": { "app": "op" } },
                                    "spec": { "containers": [] }
                                }
                            }
                        });
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(Bytes::from(dep.to_string())))
                            .expect("resp"))
                    }
                }
            });

            let epoch_slot = ActiveEpochSlot::new();
            epoch_slot.set(LeadershipEpoch::new());
            let guarded_client =
                epoch_guarded_kube_client(kube::Client::new(svc, "default"), epoch_slot.clone());
            let mut port = KubeClusterPort::new(
                guarded_client,
                Handle::current(),
                KubeClusterPortConfig::default(),
            );

            let target_ref = TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "op".into(),
                namespace: Some("default".into()),
            };
            let expected = TargetExpectedRevision::new("uid-1", 1);

            let call = tokio::task::spawn_blocking(move || {
                port.apply_target_fence(
                    "default",
                    &target_ref,
                    &expected,
                    "cupeler.org/paused",
                    Some("default/demo"),
                    None,
                )
            });

            get_entered_rx.await.expect("GET Deployment must start");
            epoch_slot.revoke_and_clear();
            let _ = release_get_tx.send(());

            let res = call.await.expect("join blocking");
            assert!(
                matches!(res, Err(PortError::Conflict(ref msg)) if msg == "leadership lost"),
                "expected PortError::Conflict(\"leadership lost\"), got {res:?}"
            );
            assert_eq!(
                patch_count.load(Ordering::SeqCst),
                0,
                "mock service must receive ZERO PATCH requests after epoch revoke"
            );
        });
    }

    #[test]
    fn kube_sandbox_backend_aborts_delete_when_epoch_revoked_mid_flight() {
        run_async(async {
            let (get_entered_tx, get_entered_rx) = tokio::sync::oneshot::channel();
            let (release_get_tx, release_get_rx) = tokio::sync::oneshot::channel();
            let get_entered_tx = Arc::new(std::sync::Mutex::new(Some(get_entered_tx)));
            let release_get_rx = Arc::new(tokio::sync::Mutex::new(Some(release_get_rx)));
            let write_count = Arc::new(AtomicUsize::new(0));

            let svc = service_fn({
                let get_entered_tx = Arc::clone(&get_entered_tx);
                let release_get_rx = Arc::clone(&release_get_rx);
                let write_count = Arc::clone(&write_count);
                move |req: Request<Body>| {
                    let get_entered_tx = Arc::clone(&get_entered_tx);
                    let release_get_rx = Arc::clone(&release_get_rx);
                    let write_count = Arc::clone(&write_count);
                    async move {
                        let method = req.method().clone();
                        if matches!(method, http::Method::POST | http::Method::DELETE) {
                            write_count.fetch_add(1, Ordering::SeqCst);
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Body::from(Bytes::from("{}")))
                                    .expect("resp"),
                            );
                        }
                        if let Some(tx) = get_entered_tx.lock().expect("lock").take() {
                            let _ = tx.send(());
                        }
                        let rx = release_get_rx.lock().await.take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                        let ns_list = json!({
                            "apiVersion": "v1",
                            "kind": "NamespaceList",
                            "metadata": { "resourceVersion": "1" },
                            "items": [{
                                "apiVersion": "v1",
                                "kind": "Namespace",
                                "metadata": {
                                    "name": "cupeler-assay-stale",
                                    "labels": {
                                        "cupeler.org/managed-by": "cupeler"
                                    },
                                    "annotations": {
                                        "cupeler.org/cupel-namespace": "default",
                                        "cupeler.org/cupel-name": "demo",
                                        "cupeler.org/run-seq": "1"
                                    }
                                }
                            }]
                        });
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(Bytes::from(ns_list.to_string())))
                            .expect("resp"))
                    }
                }
            });

            let epoch_slot = ActiveEpochSlot::new();
            epoch_slot.set(LeadershipEpoch::new());
            let guarded_client =
                epoch_guarded_kube_client(kube::Client::new(svc, "default"), epoch_slot.clone());
            let mut backend = KubeSandboxBackend::new(
                guarded_client,
                Handle::current(),
                KubeSandboxConfig {
                    controller_namespace: "cupeler-system".into(),
                    egress_canary: None,
                },
            );

            let call = tokio::task::spawn_blocking(move || {
                backend.cleanup_unusable_sandboxes("default", "demo")
            });

            get_entered_rx.await.expect("GET NamespaceList must start");
            epoch_slot.revoke_and_clear();
            let _ = release_get_tx.send(());

            let res = call.await.expect("join blocking");
            assert!(
                matches!(res, Err(SandboxError::Api(ref msg)) if msg.contains("leadership lost")),
                "expected SandboxError::Api containing leadership lost, got {res:?}"
            );
            assert_eq!(
                write_count.load(Ordering::SeqCst),
                0,
                "mock service must receive ZERO POST/DELETE requests after epoch revoke"
            );
        });
    }

    #[test]
    fn standby_readyz_drops_on_empty_holder_takeover_403_and_500() {
        run_async(async {
            use std::sync::Mutex as StdMutex;

            struct Shared {
                lease: serde_json::Value,
                put_error: Option<(StatusCode, &'static str)>,
                put_attempts: usize,
            }

            let shared = Arc::new(StdMutex::new(Shared {
                lease: json!({
                    "apiVersion": "coordination.k8s.io/v1",
                    "kind": "Lease",
                    "metadata": {
                        "name": "cupeler-leader",
                        "namespace": "cupeler-system",
                        "resourceVersion": "1"
                    },
                    "spec": {
                        "holderIdentity": "",
                        "leaseDurationSeconds": 15,
                        "leaseTransitions": 1
                    }
                }),
                put_error: Some((StatusCode::FORBIDDEN, "Forbidden")),
                put_attempts: 0,
            }));

            let svc = service_fn({
                let shared = Arc::clone(&shared);
                move |req: Request<Body>| {
                    let shared = Arc::clone(&shared);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        if path.contains("/leases") {
                            let mut st = shared.lock().expect("lock");
                            return match method {
                                http::Method::GET => Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Body::from(Bytes::from(st.lease.to_string())))
                                        .expect("resp"),
                                ),
                                http::Method::PUT => {
                                    st.put_attempts += 1;
                                    if let Some((code, reason)) = st.put_error {
                                        return Ok(Response::builder()
                                            .status(code)
                                            .header("content-type", "application/json")
                                            .body(Body::from(Bytes::from(
                                                json!({
                                                    "kind": "Status",
                                                    "apiVersion": "v1",
                                                    "status": "Failure",
                                                    "reason": reason,
                                                    "message": reason,
                                                    "code": code.as_u16()
                                                })
                                                .to_string(),
                                            )))
                                            .expect("resp"));
                                    }
                                    // Conflict simulates peer winning the race (healthy poll).
                                    Ok(Response::builder()
                                        .status(StatusCode::CONFLICT)
                                        .header("content-type", "application/json")
                                        .body(Body::from(Bytes::from(
                                            json!({
                                                "kind": "Status",
                                                "apiVersion": "v1",
                                                "status": "Failure",
                                                "reason": "Conflict",
                                                "message": "Conflict",
                                                "code": 409
                                            })
                                            .to_string(),
                                        )))
                                        .expect("resp"))
                                }
                                _ => Ok(Response::builder()
                                    .status(StatusCode::METHOD_NOT_ALLOWED)
                                    .body(Body::from(Bytes::new()))
                                    .expect("resp")),
                            };
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::from(Bytes::new()))
                            .expect("resp"))
                    }
                }
            });

            let client = kube::Client::new(svc, "default");
            let cfg = RuntimeConfig {
                namespace: Some("default".into()),
                leader_elect: true,
                leader: LeaderConfig {
                    lease_name: "cupeler-leader".into(),
                    lease_namespace: "cupeler-system".into(),
                    identity: "standby-contender".into(),
                    lease_duration_secs: 15,
                    renew_deadline_secs: 10,
                    retry_period_secs: 1,
                },
                metrics_bind_addr: "127.0.0.1:0".parse().expect("addr"),
                concurrency: 1,
                error_requeue_secs: 1,
                ..RuntimeConfig::default()
            };

            let (addr_tx, addr_rx) = oneshot::channel();
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let task = tokio::spawn(run_controller_inner(
                cfg,
                client,
                RuntimePorts {
                    cluster: InMemoryCluster::default(),
                    sandboxes: InMemorySandboxBackend::default(),
                },
                ActiveEpochSlot::new(),
                async move {
                    let _ = stop_rx.await;
                },
                Some(addr_tx),
            ));

            let addr = addr_rx.await.expect("http addr");

            // Wait for PUT 403 -> /readyz stays 503.
            tokio::time::timeout(Duration::from_secs(3), async {
                while shared.lock().expect("lock").put_attempts < 1 {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("empty-holder PUT 403 attempted");
            assert!(
                http_get(addr, "/readyz")
                    .await
                    .starts_with("HTTP/1.1 503 Service Unavailable\r\n")
            );

            // Recovery via 409 conflict -> /readyz flips to 200.
            shared.lock().expect("lock").put_error = None;
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if http_get(addr, "/readyz")
                        .await
                        .starts_with("HTTP/1.1 200 OK\r\n")
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("standby /readyz must recover to 200 after 409");

            // PUT 500 -> /readyz drops back to 503.
            shared.lock().expect("lock").put_error =
                Some((StatusCode::INTERNAL_SERVER_ERROR, "InternalError"));
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if http_get(addr, "/readyz")
                        .await
                        .starts_with("HTTP/1.1 503 Service Unavailable\r\n")
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("standby /readyz must drop to 503 on empty-holder PUT 500");

            let _ = stop_tx.send(());
            assert!(task.await.expect("join").is_ok());
        });
    }

    #[test]
    fn readyz_stays_503_when_init_done_arrives_during_shutdown_drain() {
        run_async(async {
            let metrics = Arc::new(RuntimeMetrics::new());
            metrics.set_live(true);
            metrics.set_ready(false);
            let server =
                spawn_http_server("127.0.0.1:0".parse().expect("addr"), Arc::clone(&metrics))
                    .await
                    .expect("http server");
            let addr = server.local_addr();

            // Case 1: stop_tx fires before InitDone arrives; /readyz must stay 503.
            let (store, mut writer) = kube::runtime::reflector::store::<Cupel>();
            let epoch = LeadershipEpoch::new();
            let (stop_tx, stop_rx) = watch::channel(false);
            let task = tokio::spawn(wait_and_mark_ready(
                store,
                Arc::clone(&metrics),
                epoch,
                stop_rx,
            ));

            // Yield so wait_and_mark_ready is actively awaiting store.wait_until_ready().
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = stop_tx.send(true);
            metrics.set_ready(false);
            writer.apply_watcher_event(&watcher::Event::Init);
            writer.apply_watcher_event(&watcher::Event::InitDone);
            task.await.expect("join");

            let resp = http_get(addr, "/readyz").await;
            assert!(
                resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "readyz must stay 503 when InitDone arrives during shutdown drain, got: {resp}"
            );

            // Case 2: stop_rx is already true even when InitDone has already occurred.
            let (store_ready, mut writer_ready) = kube::runtime::reflector::store::<Cupel>();
            writer_ready.apply_watcher_event(&watcher::Event::Init);
            writer_ready.apply_watcher_event(&watcher::Event::InitDone);
            let (_, already_stopped_rx) = watch::channel(true);
            wait_and_mark_ready(
                store_ready.clone(),
                Arc::clone(&metrics),
                LeadershipEpoch::new(),
                already_stopped_rx,
            )
            .await;
            let resp2 = http_get(addr, "/readyz").await;
            assert!(
                resp2.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "readyz must stay 503 when stop_rx is already true, got: {resp2}"
            );

            // Case 3: active epoch with stop_rx=false transitions /readyz to 200 on InitDone.
            let (_active_stop_tx, active_stop_rx) = watch::channel(false);
            wait_and_mark_ready(
                store_ready,
                Arc::clone(&metrics),
                LeadershipEpoch::new(),
                active_stop_rx,
            )
            .await;
            let resp3 = http_get(addr, "/readyz").await;
            assert!(
                resp3.starts_with("HTTP/1.1 200 OK\r\n"),
                "readyz must flip to 200 when active and InitDone completes, got: {resp3}"
            );

            // Case 4: revoked epoch before InitDone keeps /readyz at 503.
            metrics.set_ready(false);
            let (store_rev, mut writer_rev) = kube::runtime::reflector::store::<Cupel>();
            let revoked_epoch = LeadershipEpoch::new();
            let (_rev_stop_tx, rev_stop_rx) = watch::channel(false);
            let rev_task = tokio::spawn(wait_and_mark_ready(
                store_rev,
                Arc::clone(&metrics),
                revoked_epoch.clone(),
                rev_stop_rx,
            ));
            tokio::time::sleep(Duration::from_millis(20)).await;
            revoked_epoch.revoke();
            writer_rev.apply_watcher_event(&watcher::Event::Init);
            writer_rev.apply_watcher_event(&watcher::Event::InitDone);
            rev_task.await.expect("join");
            let resp4 = http_get(addr, "/readyz").await;
            assert!(
                resp4.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "readyz must stay 503 when epoch is revoked before InitDone, got: {resp4}"
            );

            server.shutdown().await;
        });
    }

    #[test]
    fn run_controller_with_ports_and_bound_addr_reports_ephemeral_addr() {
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
            let list_calls = Arc::new(AtomicUsize::new(0));
            let client = mock_cupel_api_client(list_calls, cupel_json);
            let cfg = RuntimeConfig {
                namespace: Some("default".into()),
                leader_elect: false,
                metrics_bind_addr: "127.0.0.1:0".parse().expect("addr"),
                concurrency: 1,
                error_requeue_secs: 1,
                ..RuntimeConfig::default()
            };

            let (addr_tx, addr_rx) = oneshot::channel();
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let task = tokio::spawn(run_controller_with_ports_and_bound_addr(
                cfg,
                client,
                RuntimePorts {
                    cluster: InMemoryCluster::default(),
                    sandboxes: InMemorySandboxBackend::default(),
                },
                async move {
                    let _ = stop_rx.await;
                },
                addr_tx,
            ));

            let bound = addr_rx.await.expect("bound addr");
            assert_ne!(bound.port(), 0);
            let health = http_get(bound, "/healthz").await;
            assert!(health.starts_with("HTTP/1.1 200 OK\r\n"), "got: {health}");

            let _ = stop_tx.send(());
            assert!(task.await.expect("join").is_ok());
        });
    }

    #[test]
    fn revoked_epoch_ends_and_restarts_after_coalesced_false_to_true_reacquire() {
        run_async(async {
            let cupel_json = json!({
                "apiVersion": "cupeler.org/v1alpha1",
                "kind": "Cupel",
                "metadata": {
                    "name": "coalesced",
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
            let shared_ports = Arc::new(Mutex::new(RuntimePorts {
                cluster,
                sandboxes: InMemorySandboxBackend::default(),
            }));
            let metrics = Arc::new(RuntimeMetrics::new());
            let epoch_slot = ActiveEpochSlot::new();

            let (leader_tx, leader_rx) = watch::channel(false);
            let (_health_tx, lease_healthy_rx) = watch::channel(true);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let supervisor = tokio::spawn(run_leader_supervisor(
                leader_rx,
                lease_healthy_rx,
                epoch_slot.clone(),
                shutdown_rx,
                client,
                Some("default".into()),
                1,
                shared_ports,
                Arc::clone(&metrics),
                1,
            ));

            // Acquire leadership and wait for initial store sync + first reconcile.
            let _ = leader_tx.send(true);
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if list_calls.load(Ordering::SeqCst) == 1
                        && metrics.ready.load(Ordering::Acquire)
                        && epoch_slot.is_active()
                        && metrics.reconciles_total.load(Ordering::Relaxed) >= 1
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .expect("initial leader epoch must sync, become ready, and reconcile");

            assert_eq!(list_calls.load(Ordering::SeqCst), 1);
            let reconciles_before = metrics.reconciles_total.load(Ordering::Relaxed);
            let errors_before = metrics.reconcile_errors_total.load(Ordering::Relaxed);
            let old_epoch = epoch_slot
                .current
                .lock()
                .expect("epoch slot lock")
                .clone()
                .expect("active epoch token");
            assert!(old_epoch.is_active());

            // Simulate LeaseElector revoking the active epoch and reacquiring before
            // the supervisor observes `false`, coalescing false -> true in the watch channel.
            epoch_slot.revoke_and_clear();
            let _ = leader_tx.send(false);
            let _ = leader_tx.send(true);

            // Without any further leader_tx update, the old revoked epoch must exit,
            // a fresh epoch must start, perform a fresh store sync, become ready, and reconcile.
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if list_calls.load(Ordering::SeqCst) >= 2
                        && epoch_slot.is_active()
                        && metrics.ready.load(Ordering::Acquire)
                        && metrics.reconciles_total.load(Ordering::Relaxed) > reconciles_before
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .expect("revoked epoch must exit and fresh epoch must sync and reconcile");

            assert!(
                !old_epoch.is_active(),
                "old epoch token must remain revoked"
            );
            assert!(
                epoch_slot.is_active(),
                "fresh epoch token must be active after coalesced reacquire"
            );
            assert!(
                metrics.ready.load(Ordering::Acquire),
                "metrics.ready must be true after fresh epoch InitDone"
            );
            assert!(
                metrics.leader_elected.load(Ordering::Acquire),
                "metrics.leader_elected must be true in the fresh leader epoch"
            );
            assert!(
                list_calls.load(Ordering::SeqCst) >= 2,
                "fresh epoch must perform a new store list sync"
            );
            assert!(
                metrics.reconciles_total.load(Ordering::Relaxed) > reconciles_before,
                "fresh epoch must execute a new reconcile"
            );
            assert_eq!(
                metrics.reconcile_errors_total.load(Ordering::Relaxed),
                errors_before,
                "fresh epoch reconcile must execute cleanly without new errors"
            );

            let _ = shutdown_tx.send(true);
            supervisor.await.expect("supervisor join");
            assert!(!epoch_slot.is_active());
        });
    }
}
