//! Generic `kube::runtime::Controller` bootstrap wiring [`LeaseElector`],
//! client-side epoch write-gating, `/healthz` + `/readyz` + `/metrics`,
//! graceful shutdown, and an opt-in `spawn_blocking` adapter for synchronous
//! reconcilers.

use std::fmt::{self, Debug};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::future::{self, Either};
use futures::{StreamExt, pin_mut};
use kube::api::Api;
use kube::core::DynamicObject;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::reflector::{ObjectRef, Store};
use kube::runtime::watcher;
use kube::{Resource, ResourceExt};
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::sync::{Mutex, oneshot, watch};

use crate::epoch::{
    ActiveEpochSlot, LeadershipEpoch, LeadershipLostError, epoch_guarded_kube_client,
    is_leadership_lost,
};
use crate::http_server::{RuntimeMetrics, spawn_http_server};
use crate::leader::{LeaderConfig, LeaseElector};
use crate::outcome::ReconcileOutcome;

/// Configuration for [`ControllerRunner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerRunnerConfig {
    /// Optional namespace to watch; `None` watches across all namespaces.
    pub namespace: Option<String>,
    /// Whether to require `coordination.k8s.io/v1` `Lease` leader election.
    pub leader_elect: bool,
    /// Leader election parameters (used when `leader_elect` is `true`).
    pub leader: LeaderConfig,
    /// Bind address for `/healthz`, `/readyz`, and `/metrics`.
    pub metrics_bind_addr: SocketAddr,
    /// Prometheus metric name prefix (e.g., `"cupeler"`).
    pub metrics_prefix: String,
    /// Maximum concurrent `kube::runtime::Controller` reconciliations (`>= 1`).
    pub concurrency: u16,
    /// Requeue backoff after a reconciliation error (seconds, `>= 1`).
    pub error_requeue_secs: u64,
}

impl Default for ControllerRunnerConfig {
    fn default() -> Self {
        Self {
            namespace: None,
            leader_elect: true,
            leader: LeaderConfig::default(),
            metrics_bind_addr: "0.0.0.0:8080".parse().expect("valid default socket addr"),
            metrics_prefix: "controller".into(),
            concurrency: 1,
            error_requeue_secs: 15,
        }
    }
}

impl ControllerRunnerConfig {
    /// Validates runner configuration invariants before starting listeners or
    /// watches.
    pub fn validate(&self) -> Result<(), RunnerError> {
        if let Some(ns) = &self.namespace
            && ns.trim().is_empty()
        {
            return Err(RunnerError::Config(
                "namespace must not be empty when specified".into(),
            ));
        }
        if self.concurrency == 0 {
            return Err(RunnerError::Config("concurrency must be >= 1".into()));
        }
        if self.error_requeue_secs == 0 {
            return Err(RunnerError::Config(
                "error-requeue-seconds must be >= 1".into(),
            ));
        }
        if self.metrics_prefix.trim().is_empty() {
            return Err(RunnerError::Config(
                "metrics prefix must not be empty".into(),
            ));
        }
        if self.leader_elect {
            self.leader.validate().map_err(RunnerError::Config)?;
        }
        Ok(())
    }
}

/// Errors returned by [`ControllerRunner::run`].
#[derive(Debug, Error)]
pub enum RunnerError {
    /// Invalid runner configuration.
    #[error("invalid runtime configuration: {0}")]
    Config(String),
    /// Failed to bind the HTTP health/metrics listener.
    #[error("failed to bind HTTP probe/metrics server: {0}")]
    HttpBind(#[source] std::io::Error),
    /// Controller loop terminated unexpectedly.
    #[error("controller runtime error: {0}")]
    Controller(String),
}

/// Context passed into each reconciliation invocation driven by
/// [`ControllerRunner`].
pub struct ReconcileContext<C> {
    /// Epoch-gated `kube::Client` for mutating API requests.
    pub client: kube::Client,
    /// User-defined controller state.
    pub state: C,
    /// Leadership epoch token for the active controller loop.
    pub epoch: LeadershipEpoch,
    /// Shared runtime metrics handle.
    pub metrics: Arc<RuntimeMetrics>,
    exec_duration: Arc<std::sync::Mutex<Option<Duration>>>,
    lock_wait: Arc<std::sync::Mutex<Option<Duration>>>,
}

impl<C> ReconcileContext<C> {
    /// Creates a new [`ReconcileContext`] with empty per-invocation timing slots.
    #[must_use]
    pub fn new(
        client: kube::Client,
        state: C,
        epoch: LeadershipEpoch,
        metrics: Arc<RuntimeMetrics>,
    ) -> Self {
        Self {
            client,
            state,
            epoch,
            metrics,
            exec_duration: Arc::new(std::sync::Mutex::new(None)),
            lock_wait: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Records the execution duration (excluding queue/mutex lock wait) for
    /// this reconciliation invocation.
    pub fn record_exec_duration(&self, duration: Duration) {
        let mut guard = self.exec_duration.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(duration);
    }

    fn take_exec_duration(&self) -> Option<Duration> {
        let mut guard = self.exec_duration.lock().unwrap_or_else(|e| e.into_inner());
        guard.take()
    }

    /// Records the mutex/queue lock wait duration for this reconciliation
    /// invocation.
    pub fn record_lock_wait(&self, duration: Duration) {
        let mut guard = self.lock_wait.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(duration);
    }

    fn take_lock_wait(&self) -> Option<Duration> {
        let mut guard = self.lock_wait.lock().unwrap_or_else(|e| e.into_inner());
        guard.take()
    }

    fn with_fresh_invocation(&self) -> Self
    where
        C: Clone,
    {
        Self {
            client: self.client.clone(),
            state: self.state.clone(),
            epoch: self.epoch.clone(),
            metrics: Arc::clone(&self.metrics),
            exec_duration: Arc::new(std::sync::Mutex::new(None)),
            lock_wait: Arc::new(std::sync::Mutex::new(None)),
        }
    }
}

impl<C: Clone> Clone for ReconcileContext<C> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            state: self.state.clone(),
            epoch: self.epoch.clone(),
            metrics: Arc::clone(&self.metrics),
            exec_duration: Arc::clone(&self.exec_duration),
            lock_wait: Arc::clone(&self.lock_wait),
        }
    }
}

/// Result timings returned by [`run_blocking_with_context`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockingReconcileReport<R> {
    /// Value returned by the synchronous reconciler.
    pub value: R,
    /// Time spent waiting to acquire the state mutex.
    pub lock_wait: Duration,
    /// Time spent executing inside `spawn_blocking` after acquiring the mutex.
    pub exec_duration: Duration,
}

/// Error returned by [`run_blocking_with_epoch`] and
/// [`run_blocking_with_context`].
#[derive(Debug, Error)]
pub enum BlockingReconcileError<E> {
    /// Leadership epoch was revoked before or during lock/execution.
    #[error("{0}")]
    LeadershipLost(#[from] LeadershipLostError),
    /// Synchronous reconciler returned an error.
    #[error("{0}")]
    Reconcile(#[source] E),
    /// `spawn_blocking` task failed to join.
    #[error("reconciliation blocking task failed: {0}")]
    Join(String),
}

fn is_leadership_lost_err(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.downcast_ref::<LeadershipLostError>().is_some() {
            return true;
        }
        if e.downcast_ref::<kube::Error>()
            .is_some_and(is_leadership_lost)
        {
            return true;
        }
        cur = e.source();
    }
    false
}

async fn run_blocking_inner<T, R, E, F>(
    state: Arc<Mutex<T>>,
    epoch: &LeadershipEpoch,
    metrics: &RuntimeMetrics,
    f: F,
) -> (
    Result<BlockingReconcileReport<R>, BlockingReconcileError<E>>,
    Option<Duration>,
    Option<Duration>,
)
where
    T: Send + 'static,
    R: Send + 'static,
    E: Send + 'static,
    F: FnOnce(&mut T, &LeadershipEpoch) -> Result<R, E> + Send + 'static,
{
    if !epoch.is_active() {
        return (
            Err(BlockingReconcileError::LeadershipLost(LeadershipLostError)),
            None,
            None,
        );
    }

    let lock_wait_started = Instant::now();
    let guard = state.lock_owned().await;
    let lock_wait = lock_wait_started.elapsed();
    metrics.record_lock_wait(lock_wait);

    if !epoch.is_active() {
        return (
            Err(BlockingReconcileError::LeadershipLost(LeadershipLostError)),
            Some(lock_wait),
            None,
        );
    }

    let epoch_for_blocking = epoch.clone();
    let exec_started = Instant::now();
    let join_res = tokio::task::spawn_blocking(move || {
        if !epoch_for_blocking.is_active() {
            return Err(BlockingReconcileError::LeadershipLost(LeadershipLostError));
        }
        let mut guard = guard;
        let result = f(&mut guard, &epoch_for_blocking);
        if !epoch_for_blocking.is_active() {
            return Err(BlockingReconcileError::LeadershipLost(LeadershipLostError));
        }
        result.map_err(BlockingReconcileError::Reconcile)
    })
    .await;
    let exec_duration = exec_started.elapsed();

    match join_res {
        Ok(Ok(value)) => (
            Ok(BlockingReconcileReport {
                value,
                lock_wait,
                exec_duration,
            }),
            Some(lock_wait),
            Some(exec_duration),
        ),
        Ok(Err(err)) => {
            let recorded = if matches!(err, BlockingReconcileError::LeadershipLost(_)) {
                None
            } else {
                Some(exec_duration)
            };
            (Err(err), Some(lock_wait), recorded)
        }
        Err(err) => (
            Err(BlockingReconcileError::Join(err.to_string())),
            Some(lock_wait),
            Some(exec_duration),
        ),
    }
}

/// Runs a legacy synchronous reconciler under `tokio::task::spawn_blocking`,
/// checking `epoch` before acquiring the mutex, after acquiring it, and both
/// before and after invoking the closure inside the blocking task, while
/// recording `last_lock_wait_ms` on `metrics`.
pub async fn run_blocking_with_epoch<T, R, E, F>(
    state: Arc<Mutex<T>>,
    epoch: &LeadershipEpoch,
    metrics: &RuntimeMetrics,
    f: F,
) -> Result<R, BlockingReconcileError<E>>
where
    T: Send + 'static,
    R: Send + 'static,
    E: Send + 'static,
    F: FnOnce(&mut T, &LeadershipEpoch) -> Result<R, E> + Send + 'static,
{
    run_blocking_inner(state, epoch, metrics, f)
        .await
        .0
        .map(|report| report.value)
}

/// Runs a legacy synchronous reconciler under `tokio::task::spawn_blocking`,
/// recording `last_lock_wait_ms` separately from execution duration on `ctx`.
pub async fn run_blocking_with_context<C, T, R, E, F>(
    ctx: &ReconcileContext<C>,
    state: Arc<Mutex<T>>,
    f: F,
) -> Result<BlockingReconcileReport<R>, BlockingReconcileError<E>>
where
    T: Send + 'static,
    R: Send + 'static,
    E: Send + 'static,
    F: FnOnce(&mut T, &LeadershipEpoch) -> Result<R, E> + Send + 'static,
{
    let (res, lock_wait, exec_duration) =
        run_blocking_inner(state, &ctx.epoch, &ctx.metrics, f).await;
    if let Some(lw) = lock_wait {
        ctx.record_lock_wait(lw);
    }
    if let Some(d) = exec_duration {
        ctx.record_exec_duration(d);
    }
    res
}

/// Resolves when the process receives `SIGINT` or (on Unix) `SIGTERM`.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM handler");
                future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let term = future::pending::<()>();

    pin_mut!(ctrl_c, term);
    let _ = future::select(ctrl_c, term).await;
    tracing::info!("shutdown signal received");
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

/// Waits for `store.wait_until_ready()` and flips `metrics.ready` to `true`
/// only while `stop_rx` is still `false` and `epoch` remains active.
pub async fn wait_and_mark_ready<K>(
    store: Store<K>,
    metrics: Arc<RuntimeMetrics>,
    epoch: LeadershipEpoch,
    stop_rx: watch::Receiver<bool>,
) where
    K: Resource + Clone + Send + Sync + 'static,
    K::DynamicType: Eq + std::hash::Hash + Clone + Send + Sync + 'static,
{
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
                    tracing::info!("initial store sync complete; controller ready");
                }
            }
        }
        Either::Left((Err(_), _)) | Either::Right(_) => {}
    }
}

fn obj_ref_label(obj_ref: &ObjectRef<DynamicObject>) -> String {
    match &obj_ref.namespace {
        Some(ns) => format!("{ns}/{}", obj_ref.name),
        None => obj_ref.name.clone(),
    }
}

#[derive(Debug)]
struct TaskErr<E>(E);

impl<E: fmt::Display> fmt::Display for TaskErr<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl<E: std::error::Error> std::error::Error for TaskErr<E> {}

#[allow(clippy::too_many_arguments)]
async fn run_controller_epoch<K, C, F, ReconcileFut, E>(
    raw_client: kube::Client,
    guarded_client: kube::Client,
    namespace: Option<String>,
    concurrency: u16,
    state: C,
    reconcile: Arc<F>,
    metrics: Arc<RuntimeMetrics>,
    error_requeue_secs: u64,
    epoch: LeadershipEpoch,
    stop_rx: watch::Receiver<bool>,
) where
    K: Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>
        + Clone
        + DeserializeOwned
        + Debug
        + Send
        + Sync
        + 'static,
    C: Clone + Send + Sync + 'static,
    F: Fn(Arc<K>, ReconcileContext<C>) -> ReconcileFut + Send + Sync + 'static,
    ReconcileFut: Future<Output = Result<ReconcileOutcome, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    let api: Api<K> = match namespace.as_deref().map(str::trim) {
        Some(ns) => Api::namespaced(raw_client, ns),
        None => Api::all(raw_client),
    };

    let rt_config = kube::runtime::Config::default().concurrency(concurrency);
    let ready_stop_rx = stop_rx.clone();
    let controller = Controller::new(api, watcher::Config::default())
        .with_config(rt_config)
        .graceful_shutdown_on(wait_for_true(stop_rx));
    let store = controller.store();

    let ready_task = tokio::spawn(wait_and_mark_ready(
        store,
        Arc::clone(&metrics),
        epoch.clone(),
        ready_stop_rx,
    ));

    let ctx = Arc::new((
        ReconcileContext::new(guarded_client, state, epoch, Arc::clone(&metrics)),
        reconcile,
        error_requeue_secs,
    ));

    let stream = controller.run(
        |obj: Arc<K>, ctx: Arc<(ReconcileContext<C>, Arc<F>, u64)>| {
            let (rctx, reconcile_fn, _) = &*ctx;
            let rctx = rctx.with_fresh_invocation();
            let reconcile_fn = Arc::clone(reconcile_fn);
            async move {
                let ns = obj.namespace().unwrap_or_default();
                let name = obj.name_any();
                if !rctx.epoch.is_active() {
                    tracing::debug!(
                        namespace = %ns,
                        name = %name,
                        "skipping reconcile after leadership loss"
                    );
                    return Ok(Action::await_change());
                }
                let started = Instant::now();
                let res = reconcile_fn(obj, rctx.clone()).await;
                let elapsed = rctx
                    .take_exec_duration()
                    .unwrap_or_else(|| started.elapsed());
                let lock_wait_ms = rctx
                    .take_lock_wait()
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                if !rctx.epoch.is_active() {
                    match res {
                        Err(err) => tracing::debug!(
                            namespace = %ns,
                            name = %name,
                            lock_wait_ms,
                            error = %err,
                            "aborting reconcile after leadership loss"
                        ),
                        Ok(_) => tracing::debug!(
                            namespace = %ns,
                            name = %name,
                            lock_wait_ms,
                            "aborting reconcile after leadership loss"
                        ),
                    }
                    return Ok(Action::await_change());
                }
                match res {
                    Ok(outcome) => {
                        rctx.metrics.record_reconcile_success(outcome, elapsed);
                        Ok(Action::from(outcome))
                    }
                    Err(err) if is_leadership_lost_err(&err) => {
                        tracing::debug!(
                            namespace = %ns,
                            name = %name,
                            lock_wait_ms,
                            "aborting reconcile after leadership loss"
                        );
                        Ok(Action::await_change())
                    }
                    Err(err) => {
                        rctx.metrics.record_reconcile_error(elapsed);
                        tracing::warn!(
                            namespace = %ns,
                            name = %name,
                            error = %err,
                            lock_wait_ms,
                            duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                            "reconciliation failed"
                        );
                        Err(TaskErr(err))
                    }
                }
            }
        },
        |_obj: Arc<K>, _err: &TaskErr<E>, ctx: Arc<(ReconcileContext<C>, Arc<F>, u64)>| {
            Action::requeue(Duration::from_secs(ctx.2.max(1)))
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
    metrics.set_ready(false);
}

/// Supervises leader/standby controller epochs with Dekker-barrier protection
/// against coalesced `false -> true` leadership transitions and healthy-standby
/// `/readyz` semantics.
#[allow(clippy::too_many_arguments)]
pub async fn run_leader_supervisor<K, C, F, ReconcileFut, E>(
    mut leader_rx: watch::Receiver<bool>,
    mut lease_healthy_rx: watch::Receiver<bool>,
    epoch_slot: ActiveEpochSlot,
    mut shutdown_rx: watch::Receiver<bool>,
    raw_client: kube::Client,
    guarded_client: kube::Client,
    namespace: Option<String>,
    concurrency: u16,
    state: C,
    reconcile: Arc<F>,
    metrics: Arc<RuntimeMetrics>,
    error_requeue_secs: u64,
) where
    K: Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>
        + Clone
        + DeserializeOwned
        + Debug
        + Send
        + Sync
        + 'static,
    C: Clone + Send + Sync + 'static,
    F: Fn(Arc<K>, ReconcileContext<C>) -> ReconcileFut + Send + Sync + 'static,
    ReconcileFut: Future<Output = Result<ReconcileOutcome, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if *leader_rx.borrow_and_update() {
            let epoch_token = epoch_slot.activate_new();
            if !epoch_token.is_active() || !*leader_rx.borrow() {
                epoch_token.revoke();
                epoch_slot.revoke_and_clear();
                continue;
            }
            metrics.set_leader_elected(true);
            metrics.set_ready(false);
            let (epoch_stop_tx, epoch_stop_rx) = watch::channel(false);
            let mut epoch = tokio::spawn(run_controller_epoch(
                raw_client.clone(),
                guarded_client.clone(),
                namespace.clone(),
                concurrency,
                state.clone(),
                Arc::clone(&reconcile),
                Arc::clone(&metrics),
                error_requeue_secs,
                epoch_token.clone(),
                epoch_stop_rx,
            ));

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

/// Generic production controller bootstrap wiring [`LeaseElector`],
/// [`epoch_guarded_kube_client`], `/healthz` + `/readyz` + `/metrics`, and
/// graceful shutdown.
pub struct ControllerRunner {
    config: ControllerRunnerConfig,
    metrics: Option<Arc<RuntimeMetrics>>,
    epoch_slot: Option<ActiveEpochSlot>,
    bound_addr_tx: Option<oneshot::Sender<SocketAddr>>,
}

impl ControllerRunner {
    /// Creates a new [`ControllerRunner`] with `config`.
    #[must_use]
    pub fn new(config: ControllerRunnerConfig) -> Self {
        Self {
            config,
            metrics: None,
            epoch_slot: None,
            bound_addr_tx: None,
        }
    }

    /// Supplies a custom [`RuntimeMetrics`] instance (e.g., with extra
    /// Prometheus metrics registered).
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<RuntimeMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Supplies a pre-created [`ActiveEpochSlot`] so callers can share the
    /// same slot with an already-wrapped `kube::Client`.
    #[must_use]
    pub fn with_epoch_slot(mut self, slot: ActiveEpochSlot) -> Self {
        self.epoch_slot = Some(slot);
        self
    }

    /// Sends the actual bound HTTP probe/metrics socket address once ready.
    #[must_use]
    pub fn with_bound_addr_sender(mut self, tx: oneshot::Sender<SocketAddr>) -> Self {
        self.bound_addr_tx = Some(tx);
        self
    }

    /// Runs the controller until `shutdown` resolves.
    ///
    /// Reflector watches and `LeaseElector` renewals always use the raw
    /// `client`; `reconcile` receives an epoch-gated `kube::Client` inside
    /// [`ReconcileContext::client`].
    pub async fn run<K, C, F, ReconcileFut, E>(
        self,
        client: kube::Client,
        state: C,
        reconcile: F,
        shutdown: impl Future<Output = ()> + Send + Sync + 'static,
    ) -> Result<(), RunnerError>
    where
        K: Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>
            + Clone
            + DeserializeOwned
            + Debug
            + Send
            + Sync
            + 'static,
        C: Clone + Send + Sync + 'static,
        F: Fn(Arc<K>, ReconcileContext<C>) -> ReconcileFut + Send + Sync + 'static,
        ReconcileFut: Future<Output = Result<ReconcileOutcome, E>> + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        self.config.validate()?;

        let metrics = self
            .metrics
            .unwrap_or_else(|| Arc::new(RuntimeMetrics::with_prefix(&self.config.metrics_prefix)));
        let epoch_slot = self.epoch_slot.unwrap_or_default();
        let guarded_client = epoch_guarded_kube_client(client.clone(), epoch_slot.clone());

        let http_server = spawn_http_server(self.config.metrics_bind_addr, Arc::clone(&metrics))
            .await
            .map_err(RunnerError::HttpBind)?;
        let local_addr = http_server.local_addr();
        if let Some(tx) = self.bound_addr_tx {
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

        let reconcile = Arc::new(reconcile);
        let mut exit_err: Option<RunnerError> = None;

        if !self.config.leader_elect {
            let epoch_token = epoch_slot.activate_new();
            let (stop_tx, stop_rx) = watch::channel(false);
            let mut epoch = tokio::spawn(run_controller_epoch(
                client,
                guarded_client,
                self.config.namespace,
                self.config.concurrency,
                state,
                reconcile,
                Arc::clone(&metrics),
                self.config.error_requeue_secs,
                epoch_token,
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
                                exit_err = Some(RunnerError::Controller(
                                    "controller epoch exited unexpectedly".into(),
                                ));
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "controller epoch task failed");
                                exit_err = Some(RunnerError::Controller(err.to_string()));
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
            let elector = LeaseElector::new(client.clone(), self.config.leader)
                .with_epoch_slot(epoch_slot.clone());
            let leader_rx = elector.subscribe();
            let lease_healthy_rx = elector.subscribe_lease_healthy();
            let (elector_stop_tx, elector_stop_rx) = watch::channel(false);
            let elector_task = tokio::spawn(elector.run(elector_stop_rx));
            let shutdown_check_rx = shutdown_rx.clone();

            run_leader_supervisor(
                leader_rx,
                lease_healthy_rx,
                epoch_slot.clone(),
                shutdown_rx,
                client,
                guarded_client,
                self.config.namespace,
                self.config.concurrency,
                state,
                reconcile,
                Arc::clone(&metrics),
                self.config.error_requeue_secs,
            )
            .await;

            let shutdown_requested = *shutdown_check_rx.borrow();
            let _ = elector_stop_tx.send(true);
            exit_err = finish_elector_task(elector_task, shutdown_requested).await;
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
}

async fn finish_elector_task(
    elector_task: tokio::task::JoinHandle<()>,
    shutdown_requested: bool,
) -> Option<RunnerError> {
    match elector_task.await {
        Ok(()) if shutdown_requested => None,
        Ok(()) => {
            tracing::error!("leader elector task exited unexpectedly");
            Some(RunnerError::Controller(
                "leader elector task exited unexpectedly".into(),
            ))
        }
        Err(err) => {
            tracing::error!(error = %err, "leader elector task failed");
            Some(RunnerError::Controller(format!(
                "leader elector task failed: {err}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_runner_config() {
        let cfg = ControllerRunnerConfig::default();
        assert!(cfg.validate().is_ok());

        let mut bad = cfg.clone();
        bad.namespace = Some(" ".into());
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.concurrency = 0;
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.error_requeue_secs = 0;
        assert!(bad.validate().is_err());

        bad = cfg.clone();
        bad.metrics_prefix = " ".into();
        assert!(bad.validate().is_err());

        bad = cfg;
        bad.leader.retry_period_secs = 0;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn finish_elector_task_distinguishes_shutdown_early_exit_and_panic() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            // 1. Clean exit when shutdown was requested -> Ok (None).
            let clean = tokio::spawn(async {});
            assert!(finish_elector_task(clean, true).await.is_none());

            // 2. Clean exit when shutdown was NOT requested -> RunnerError::Controller.
            let early = tokio::spawn(async {});
            let err = finish_elector_task(early, false)
                .await
                .expect("early exit must report RunnerError::Controller");
            assert!(
                matches!(err, RunnerError::Controller(ref msg) if msg.contains("exited unexpectedly")),
                "unexpected error: {err:?}"
            );

            // 3. Panic (with or without shutdown requested) -> RunnerError::Controller.
            let panicked = tokio::spawn(async { panic!("simulated elector panic") });
            let err = finish_elector_task(panicked, false)
                .await
                .expect("panic must report RunnerError::Controller");
            assert!(
                matches!(err, RunnerError::Controller(ref msg) if msg.contains("leader elector task failed")),
                "unexpected error: {err:?}"
            );

            let panicked_during_shutdown =
                tokio::spawn(async { panic!("simulated shutdown panic") });
            let err = finish_elector_task(panicked_during_shutdown, true)
                .await
                .expect("panic during shutdown must still report RunnerError::Controller");
            assert!(matches!(err, RunnerError::Controller(_)));
        });
    }
}
