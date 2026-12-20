//! Live Kubernetes implementation of [`ClusterPort`] backed by `kube::Client`.

mod discovery;
mod remediate;
mod workload;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint};
use cupeler_core::quiescence::ObservationFrame;
use cupeler_core::snapshot::ClusterSnapshot;
pub(super) use cupeler_sandbox::kube_backend::api_resource_for_gvr;
use cupeler_sandbox::kube_backend::run_sync_on_handle;
use cupeler_types::{
    Cupel, CupelStatus, GvrSelector, MAX_PROD_QUIET_PERIOD_SECONDS, ObjectKey, StatusStripRule,
    TargetRef,
};
use k8s_openapi::api::apps::v1::Deployment;
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};
use serde_json::{Value, json};
use tokio::runtime::Handle;

use crate::port::{
    ClusterPort, ObjectPreconditions, PortError, ScrubTargetGuard, TargetExpectedRevision,
    TargetWorkloadStatus,
};
use crate::reconciler::PROD_OSCILLATION_CHURN_THRESHOLD;

/// Minimum retained [`ObservationFrame`] buffer size required so hot-loop and
/// write-war detection (`PROD_OSCILLATION_CHURN_THRESHOLD` transitions plus a
/// pre-`since_ts` anchor frame) always has sufficient history.
pub const MIN_OBSERVATION_FRAMES: usize = PROD_OSCILLATION_CHURN_THRESHOLD + 2;

/// Default page size passed to paginated Kubernetes `LIST` requests.
pub(super) const DEFAULT_LIST_PAGE_LIMIT: u32 = 500;

/// Wall-clock source returning UNIX epoch seconds.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Runtime configuration for [`KubeClusterPort`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KubeClusterPortConfig {
    /// Maximum number of retained [`ObservationFrame`]s per `(target, footprint)`
    /// (clamped to at least [`MIN_OBSERVATION_FRAMES`]).
    pub max_observation_frames: usize,
    /// Maximum number of retained `(target, footprint)` observation scopes
    /// (clamped to at least `1`).
    pub max_observation_scopes: usize,
}

impl Default for KubeClusterPortConfig {
    fn default() -> Self {
        Self {
            max_observation_frames: 64,
            max_observation_scopes: 256,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct CachedResourceMeta {
    pub(super) namespaced: bool,
    pub(super) kind: String,
    pub(super) has_status_subresource: bool,
}

/// Wall-clock idle time after which a cached observation scope may be evicted
/// even if it is not yet cold by request count.
const OBSERVATION_SCOPE_STALE_SECS: u64 = 600;

/// Wall-clock idle time before a single-sample resident scope (or deferred
/// contender entry) may be evicted due to inactivity. Protecting 1-sample
/// entries by wall clock rather than request count prevents high-cardinality
/// bursts from resetting slow-polling scopes' baselines.
const OBSERVATION_SCOPE_ONE_FRAME_PROTECT_SECS: u64 = 120;

/// Upper bound on single-sample / waiting observation scope wall-clock protection
/// so extreme `prodQuietPeriodSeconds` values cannot pin cache slots across tenants.
const MAX_OBSERVATION_SCOPE_PROTECT_SECS: u64 = 900;

/// Upper bound on resident observation scope wall-clock staleness eviction.
const MAX_OBSERVATION_SCOPE_STALE_SECS: u64 = 1_800;

/// Default quiet duration required before rotating a stable resident scope
/// when the caller did not specify a non-zero `prodQuietPeriodSeconds`.
const DEFAULT_ROTATION_QUIET_SECS: u64 = 30;

/// Computes the wall-clock protection window for single-sample residents and
/// deferred contenders so a scope polling at `quiet_period_secs` is never
/// expired before its second poll arrives, while bounding worst-case slot pinning.
pub(super) fn protect_secs_for_quiet_period(quiet_period_secs: u64) -> u64 {
    quiet_period_secs.saturating_add(60).clamp(
        OBSERVATION_SCOPE_ONE_FRAME_PROTECT_SECS,
        MAX_OBSERVATION_SCOPE_PROTECT_SECS,
    )
}

/// Computes the wall-clock staleness eviction window from a clamped `protect_secs`.
pub(super) fn stale_secs_for_protect(protect_secs: u64) -> u64 {
    protect_secs.saturating_mul(2).clamp(
        OBSERVATION_SCOPE_STALE_SECS,
        MAX_OBSERVATION_SCOPE_STALE_SECS,
    )
}

#[derive(Debug)]
pub(super) struct ObservationHistoryEntry {
    admitted_seq: u64,
    admitted_ts: u64,
    last_access: u64,
    last_seen_ts: u64,
    protect_secs: u64,
    stale_secs: u64,
    required_quiet_secs: u64,
    max_residency_secs: u64,
    pub(super) sample_count: usize,
    pub(super) change_count: usize,
    pub(super) stable_since_ts: u64,
    pub(super) observed_quiet_secs: u64,
    pub(super) frames: VecDeque<ObservationFrame>,
}

impl ObservationHistoryEntry {
    fn is_rotatable(&self, now_ts: u64) -> bool {
        // 1. Actual churn criterion (3+ real transitions observed for hot-loop/write-war).
        if self.change_count >= PROD_OSCILLATION_CHURN_THRESHOLD {
            return true;
        }
        // 2. Stable quiet-time criterion (spanned required quiet duration with >= 2 samples).
        if self.sample_count >= 2 && self.observed_quiet_secs >= self.required_quiet_secs {
            return true;
        }
        // 3. Bounded fallback for stalled / continuously-resetting scopes
        // (required_quiet_secs + protect_secs, up to 4500s).
        self.sample_count >= 2 && now_ts.saturating_sub(self.admitted_ts) >= self.max_residency_secs
    }
}

#[derive(Debug)]
struct WaitingScope {
    last_seen_ts: u64,
    protect_secs: u64,
    hits: u64,
}

#[derive(Default, Debug)]
pub(super) struct ObservationHistoryCache {
    next_seq: u64,
    entries: BTreeMap<(String, String, String), ObservationHistoryEntry>,
    /// Bounded map of recently missed scopes deferred to avoid churning
    /// resident entries on one-off scans. Entries expire only by wall clock
    /// (`w.protect_secs`) and are never evicted by arrival overflow; a
    /// recurring miss (`hits >= 2`) rotates out the oldest admitted resident
    /// that satisfies [`ObservationHistoryEntry::is_rotatable`].
    waiting: BTreeMap<(String, String, String), WaitingScope>,
}

impl ObservationHistoryCache {
    #[cfg(test)]
    pub(super) fn get_or_admit(
        &mut self,
        key: (String, String, String),
        now_ts: u64,
        max_scopes: usize,
    ) -> Option<&mut ObservationHistoryEntry> {
        self.get_or_admit_with_protect(
            key,
            now_ts,
            max_scopes,
            OBSERVATION_SCOPE_ONE_FRAME_PROTECT_SECS,
            0,
        )
    }

    pub(super) fn get_or_admit_with_protect(
        &mut self,
        key: (String, String, String),
        now_ts: u64,
        max_scopes: usize,
        protect_secs: u64,
        quiet_period_secs: u64,
    ) -> Option<&mut ObservationHistoryEntry> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let limit = max_scopes.max(1);
        let protect_secs = protect_secs.clamp(
            OBSERVATION_SCOPE_ONE_FRAME_PROTECT_SECS,
            MAX_OBSERVATION_SCOPE_PROTECT_SECS,
        );
        let stale_secs = stale_secs_for_protect(protect_secs);
        let required_quiet_secs = if quiet_period_secs == 0 {
            DEFAULT_ROTATION_QUIET_SECS
        } else {
            quiet_period_secs.min(MAX_PROD_QUIET_PERIOD_SECONDS)
        };
        let max_residency_secs = required_quiet_secs
            .saturating_add(protect_secs)
            .max(OBSERVATION_SCOPE_ONE_FRAME_PROTECT_SECS);

        if !self.entries.contains_key(&key) && self.entries.len() >= limit {
            self.waiting
                .retain(|_, w| now_ts.saturating_sub(w.last_seen_ts) < w.protect_secs);
            let stale_victim = self
                .entries
                .iter()
                .filter(|(_, e)| now_ts.saturating_sub(e.last_seen_ts) >= e.stale_secs)
                .min_by_key(|(_, e)| e.last_access)
                .map(|(k, _)| k.clone());
            let cold_victim = stale_victim.is_none().then(|| {
                self.entries
                    .iter()
                    .filter(|(_, e)| {
                        e.sample_count <= 1
                            && now_ts.saturating_sub(e.last_seen_ts) >= e.protect_secs
                    })
                    .min_by_key(|(_, e)| e.last_access)
                    .map(|(k, _)| k.clone())
            });
            let victim = stale_victim.or_else(|| cold_victim.flatten()).or_else(|| {
                if let Some(w) = self.waiting.get_mut(&key) {
                    w.hits = w.hits.saturating_add(1);
                    w.last_seen_ts = w.last_seen_ts.max(now_ts);
                    w.protect_secs = w.protect_secs.max(protect_secs);
                    if w.hits >= 2 {
                        return self
                            .entries
                            .iter()
                            .filter(|(_, e)| e.is_rotatable(now_ts))
                            .min_by_key(|(_, e)| e.admitted_seq)
                            .map(|(k, _)| k.clone());
                    }
                    return None;
                }
                if self.waiting.len() < limit {
                    self.waiting.insert(
                        key.clone(),
                        WaitingScope {
                            last_seen_ts: now_ts,
                            protect_secs,
                            hits: 1,
                        },
                    );
                }
                None
            })?;
            self.entries.remove(&victim);
            self.waiting.remove(&key);
        }

        self.waiting.remove(&key);
        let entry = self
            .entries
            .entry(key)
            .or_insert_with(|| ObservationHistoryEntry {
                admitted_seq: seq,
                admitted_ts: now_ts,
                last_access: seq,
                last_seen_ts: now_ts,
                protect_secs,
                stale_secs,
                required_quiet_secs,
                max_residency_secs,
                sample_count: 0,
                change_count: 0,
                stable_since_ts: now_ts,
                observed_quiet_secs: 0,
                frames: VecDeque::new(),
            });
        entry.last_access = seq;
        entry.last_seen_ts = entry.last_seen_ts.max(now_ts);
        entry.protect_secs = entry.protect_secs.max(protect_secs);
        entry.stale_secs = entry.stale_secs.max(stale_secs);
        entry.required_quiet_secs = entry.required_quiet_secs.max(required_quiet_secs);
        entry.max_residency_secs = entry.max_residency_secs.max(max_residency_secs);
        Some(entry)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Live Kubernetes implementation of [`ClusterPort`].
///
/// Executes host-cluster CRUD, RBAC and API-group introspection, cluster
/// snapshotting, bounded quiescence tracking, target fencing / circuit-breaking
/// with optimistic concurrency (`resourceVersion`), and target-`ServiceAccount`
/// impersonated remediation scrubs.
///
/// **Runtime note:** `handle` should belong to a multi-threaded Tokio runtime
/// (or a dedicated runtime separate from any `current_thread` caller).
/// [`ClusterPort`] calls bridge safely via `block_in_place` on multi-threaded
/// runtimes and a scoped thread on `current_thread` runtimes.
pub struct KubeClusterPort {
    client: kube::Client,
    handle: Handle,
    config: KubeClusterPortConfig,
    clock: ClockFn,
    observation_history: Mutex<ObservationHistoryCache>,
    resource_meta: Mutex<BTreeMap<(String, String, String), CachedResourceMeta>>,
    crd_status_defaults: Mutex<BTreeMap<(String, String, String), Option<Value>>>,
}

impl KubeClusterPort {
    /// Constructs a live [`KubeClusterPort`] using the system wall clock.
    #[must_use]
    pub fn new(client: kube::Client, handle: Handle, mut config: KubeClusterPortConfig) -> Self {
        config.max_observation_frames = config.max_observation_frames.max(MIN_OBSERVATION_FRAMES);
        config.max_observation_scopes = config.max_observation_scopes.max(1);
        let clock: ClockFn = Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
        Self {
            client,
            handle,
            config,
            clock,
            observation_history: Mutex::new(ObservationHistoryCache::default()),
            resource_meta: Mutex::new(BTreeMap::new()),
            crd_status_defaults: Mutex::new(BTreeMap::new()),
        }
    }

    /// Constructs a [`KubeClusterPort`] with an injectable clock (for unit tests).
    #[must_use]
    pub fn with_clock(
        client: kube::Client,
        handle: Handle,
        mut config: KubeClusterPortConfig,
        clock: ClockFn,
    ) -> Self {
        config.max_observation_frames = config.max_observation_frames.max(MIN_OBSERVATION_FRAMES);
        config.max_observation_scopes = config.max_observation_scopes.max(1);
        Self {
            client,
            handle,
            config,
            clock,
            observation_history: Mutex::new(ObservationHistoryCache::default()),
            resource_meta: Mutex::new(BTreeMap::new()),
            crd_status_defaults: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn run_sync<F>(&self, fut: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        run_sync_on_handle(&self.handle, "KubeClusterPort", fut)
    }

    async fn get_cupel_async(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
        let api: Api<Cupel> = Api::namespaced(self.client.clone(), ns);
        api.get_opt(name).await.map_err(map_kube_error)
    }

    async fn patch_cupel_finalizers_async(
        &self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError> {
        let api: Api<Cupel> = Api::namespaced(self.client.clone(), ns);
        let finalizers_val = if finalizers.is_empty() {
            Value::Null
        } else {
            json!(finalizers)
        };
        let metadata = match resource_version {
            Some("") => {
                return Err(PortError::Conflict(format!(
                    "{ns}/{name}: empty expected resourceVersion"
                )));
            }
            Some(rv) => json!({
                "resourceVersion": rv,
                "finalizers": finalizers_val,
            }),
            None => json!({
                "finalizers": finalizers_val,
            }),
        };
        let body = json!({ "metadata": metadata });
        api.patch(name, &PatchParams::default(), &Patch::Merge(&body))
            .await
            .map_err(map_kube_error)
    }

    async fn update_cupel_status_async(
        &self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError> {
        let api: Api<Cupel> = Api::namespaced(self.client.clone(), ns);
        let mut existing = api
            .get_opt(name)
            .await
            .map_err(map_kube_error)?
            .ok_or_else(|| PortError::NotFound(format!("{ns}/{name}")))?;
        if let Some(expected_rv) = resource_version
            && existing.metadata.resource_version.as_deref() != Some(expected_rv)
        {
            return Err(PortError::Conflict(format!("{ns}/{name}")));
        }
        if existing.status.as_ref() == Some(&status) {
            return Ok(existing);
        }
        existing.status = Some(status);
        api.replace_status(name, &PostParams::default(), &existing)
            .await
            .map_err(map_kube_error)
    }
}

impl ClusterPort for KubeClusterPort {
    fn now_secs(&self) -> u64 {
        (self.clock)()
    }

    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
        self.run_sync(self.get_cupel_async(ns, name))
    }

    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError> {
        self.run_sync(self.patch_cupel_finalizers_async(ns, name, resource_version, finalizers))
    }

    fn update_cupel_status(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError> {
        self.run_sync(self.update_cupel_status_async(ns, name, resource_version, status))
    }

    fn inspect_target(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError> {
        self.run_sync(self.inspect_target_async(ns, target_ref))
    }

    fn target_workload_status(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<TargetWorkloadStatus, PortError> {
        self.run_sync(self.target_workload_status_async(ns, target_ref))
    }

    fn observation_frames(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
    ) -> Result<Vec<ObservationFrame>, PortError> {
        self.observation_frames_with_quiet_period(ns, target_ref, footprint, since_ts, 0)
    }

    fn observation_frames_with_quiet_period(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
        quiet_period_secs: u64,
    ) -> Result<Vec<ObservationFrame>, PortError> {
        self.run_sync(self.observation_frames_async(
            ns,
            target_ref,
            footprint,
            since_ts,
            quiet_period_secs,
        ))
    }

    fn snapshot_cluster(
        &self,
        footprint: &DiscoveredFootprint,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError> {
        self.run_sync(self.snapshot_cluster_async(footprint, target_ns))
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
        self.run_sync(self.apply_target_fence_async(
            ns,
            target_ref,
            expected,
            pause_annotation,
            fenced_by,
            fence_plan_json,
        ))
    }

    fn mark_target_scrub_completed(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError> {
        self.run_sync(self.mark_target_scrub_completed_async(ns, target_ref, fenced_by))
    }

    fn unfence_and_restart_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.run_sync(self.unfence_and_restart_target_async(
            ns,
            target_ref,
            pause_annotation,
            fenced_by,
            restart_token,
        ))
    }

    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.run_sync(self.bounce_target_pods_async(ns, target_ref, expected, restart_token))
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
        self.run_sync(self.circuit_break_target_async(
            ns,
            target_ref,
            expected,
            pause_annotation,
            owner,
            generation,
            allow_scale_zero,
        ))
    }

    fn clear_circuit_breaker(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        expected_owner: &str,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.run_sync(self.clear_circuit_breaker_async(
            ns,
            target_ref,
            pause_annotation,
            expected_owner,
            restart_token,
        ))
    }

    fn delete_object(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.run_sync(self.delete_object_async(target_ns, target_ref, guard, key, preconditions))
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
        self.run_sync(self.strip_object_status_async(
            target_ns,
            target_ref,
            guard,
            key,
            rules,
            preconditions,
        ))
    }

    fn target_deployment(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<Option<Arc<Deployment>>, PortError> {
        self.run_sync(self.target_deployment_async(ns, target_ref))
    }

    fn crd_manifests_for_gvrs(
        &self,
        gvrs: &BTreeSet<GvrSelector>,
    ) -> Result<Vec<Value>, PortError> {
        self.run_sync(self.crd_manifests_for_gvrs_async(gvrs))
    }
}

pub(super) fn map_kube_error(err: kube::Error) -> PortError {
    match err {
        kube::Error::Api(status) => match status.code {
            404 => PortError::NotFound(format!("{status}")),
            409 | 412 => PortError::Conflict(format!("{status}")),
            401 | 403 => PortError::Forbidden(format!("{status}")),
            400 | 422 => PortError::Invalid(format!("{status}")),
            _ => PortError::Transport(format!("{status}")),
        },
        kube::Error::BuildRequest(inner) => PortError::Invalid(inner.to_string()),
        kube::Error::Service(inner) if inner.is::<crate::runtime::LeadershipLostError>() => {
            PortError::Conflict("leadership lost".into())
        }
        other => PortError::Transport(other.to_string()),
    }
}

pub(super) fn is_status_code(err: &kube::Error, code: u16) -> bool {
    matches!(err, kube::Error::Api(status) if status.code == code)
}

pub(super) async fn list_all_typed_with_params<K>(
    api: &Api<K>,
    base: &ListParams,
) -> Result<Vec<K>, kube::Error>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let mut items = Vec::new();
    let mut continue_token: Option<String> = None;
    let base = if base.limit.is_none() {
        base.clone().limit(DEFAULT_LIST_PAGE_LIMIT)
    } else {
        base.clone()
    };
    loop {
        let lp = match continue_token.as_deref() {
            Some(tok) => base.clone().continue_token(tok),
            None => base.clone(),
        };
        let page = api.list(&lp).await?;
        items.extend(page.items);
        continue_token = page.metadata.continue_.filter(|c| !c.is_empty());
        if continue_token.is_none() {
            break;
        }
    }
    Ok(items)
}

pub(super) async fn list_all_typed<K>(api: &Api<K>) -> Result<Vec<K>, kube::Error>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    list_all_typed_with_params(api, &ListParams::default()).await
}
