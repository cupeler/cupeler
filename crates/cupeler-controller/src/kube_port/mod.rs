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
use cupeler_types::{Cupel, CupelStatus, GvrSelector, ObjectKey, StatusStripRule, TargetRef};
use k8s_openapi::api::apps::v1::Deployment;
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};
use kube::core::{ApiResource, DynamicObject};
use serde_json::{Value, json};
use tokio::runtime::{Handle, RuntimeFlavor};

use crate::port::{
    ClusterPort, ObjectPreconditions, PortError, TargetExpectedRevision, TargetWorkloadStatus,
};

/// Wall-clock source returning UNIX epoch seconds.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Runtime configuration for [`KubeClusterPort`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KubeClusterPortConfig {
    /// Maximum number of retained [`ObservationFrame`]s per target workload
    /// (clamped to at least `2`).
    pub max_observation_frames: usize,
}

impl Default for KubeClusterPortConfig {
    fn default() -> Self {
        Self {
            max_observation_frames: 64,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct CachedResourceMeta {
    pub(super) namespaced: bool,
    pub(super) kind: String,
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
    observation_history: Mutex<BTreeMap<(String, String), VecDeque<ObservationFrame>>>,
    resource_meta: Mutex<BTreeMap<(String, String, String), CachedResourceMeta>>,
}

impl KubeClusterPort {
    /// Constructs a live [`KubeClusterPort`] using the system wall clock.
    #[must_use]
    pub fn new(client: kube::Client, handle: Handle, mut config: KubeClusterPortConfig) -> Self {
        config.max_observation_frames = config.max_observation_frames.max(2);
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
            observation_history: Mutex::new(BTreeMap::new()),
            resource_meta: Mutex::new(BTreeMap::new()),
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
        config.max_observation_frames = config.max_observation_frames.max(2);
        Self {
            client,
            handle,
            config,
            clock,
            observation_history: Mutex::new(BTreeMap::new()),
            resource_meta: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn run_sync<F>(&self, fut: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        match Handle::try_current() {
            Ok(current) if current.runtime_flavor() == RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| self.handle.block_on(fut))
            }
            Ok(current) => {
                assert_ne!(
                    current.id(),
                    self.handle.id(),
                    "KubeClusterPort cannot synchronously bridge onto the same CurrentThread Tokio runtime; pass a MultiThread or separate runtime Handle"
                );
                std::thread::scope(|s| match s.spawn(|| self.handle.block_on(fut)).join() {
                    Ok(out) => out,
                    Err(payload) => std::panic::resume_unwind(payload),
                })
            }
            Err(_) => self.handle.block_on(fut),
        }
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
        self.run_sync(self.observation_frames_async(ns, target_ref, footprint, since_ts))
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
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.run_sync(self.delete_object_async(target_ns, target_ref, key, preconditions))
    }

    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.run_sync(self.strip_object_status_async(
            target_ns,
            target_ref,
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
        other => PortError::Transport(other.to_string()),
    }
}

pub(super) fn is_status_code(err: &kube::Error, code: u16) -> bool {
    matches!(err, kube::Error::Api(status) if status.code == code)
}

pub(super) fn api_resource_for_gvr(gvr: &GvrSelector) -> ApiResource {
    let api_version = if gvr.group.is_empty() {
        gvr.version.clone()
    } else {
        format!("{}/{}", gvr.group, gvr.version)
    };
    ApiResource {
        group: gvr.group.clone(),
        version: gvr.version.clone(),
        api_version,
        kind: gvr.resource.clone(),
        plural: gvr.resource.clone(),
    }
}

pub(super) async fn list_all_dynamic(
    api: &Api<DynamicObject>,
) -> Result<(Vec<DynamicObject>, Option<String>), kube::Error> {
    let mut items = Vec::new();
    let mut list_kind = None;
    let mut continue_token: Option<String> = None;
    loop {
        let lp = match continue_token.as_deref() {
            Some(tok) => ListParams::default().continue_token(tok),
            None => ListParams::default(),
        };
        let page = api.list(&lp).await?;
        if list_kind.is_none() && !page.types.kind.is_empty() {
            list_kind = Some(page.types.kind);
        }
        items.extend(page.items);
        continue_token = page.metadata.continue_.filter(|c| !c.is_empty());
        if continue_token.is_none() {
            break;
        }
    }
    Ok((items, list_kind))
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
