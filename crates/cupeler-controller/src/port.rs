//! Kubernetes API port abstraction ([`ClusterPort`]) and an in-memory
//! cluster implementation ([`InMemoryCluster`]) modeling optimistic concurrency
//! (`resourceVersion`), finalizers, watch queues, and target workloads.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint};
use cupeler_core::quiescence::{ObjectVersionSample, ObservationFrame};
pub use cupeler_core::remediate::ObjectPreconditions;
use cupeler_core::sanitize::apply_status_strip_rule;
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::SandboxError;
use cupeler_types::{Cupel, CupelStatus, GvrSelector, ObjectKey, StatusStripRule, TargetRef};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

/// Annotation identifying which `Cupel` (`<ns>/<name>`) placed a remediation fence.
pub const FENCED_BY_ANNOTATION: &str = "cupeler.org/fenced-by";
/// Annotation storing the target workload's `spec.replicas` prior to fencing or circuit-breaking.
pub const PRE_FENCE_REPLICAS_ANNOTATION: &str = "cupeler.org/pre-fence-replicas";
/// Annotation storing the serialized [`PersistedFencePlan`] while fenced.
pub const FENCE_PLAN_ANNOTATION: &str = "cupeler.org/fence-plan";
/// Annotation indicating a target workload is currently circuit-broken (`"true"`).
pub const CIRCUIT_BROKEN_ANNOTATION: &str = "cupeler.org/circuit-broken";
/// Annotation identifying which `Cupel` (`<ns>/<name>`) set the circuit-breaker latch.
pub const CIRCUIT_BROKEN_BY_ANNOTATION: &str = "cupeler.org/circuit-broken-by";
/// Annotation recording the `Cupel.metadata.generation` that triggered circuit-breaking.
pub const CIRCUIT_BROKEN_GEN_ANNOTATION: &str = "cupeler.org/circuit-broken-generation";
/// Pod template annotation bumped to trigger a rolling restart after bounce or unfence.
pub const RESTARTED_GEN_ANNOTATION: &str = "cupeler.org/restarted-generation";
/// Default pause annotation applied when fencing or circuit-breaking a workload.
pub const DEFAULT_PAUSE_ANNOTATION: &str = "cupeler.org/paused";

/// Single scrub operation recorded inside [`PersistedFencePlan`].
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum PersistedScrubAction {
    /// Delete an orphaned child object from the cluster.
    DeleteObject {
        /// Key of the orphaned object.
        key: ObjectKey,
        /// Optimistic concurrency preconditions checked before deletion.
        #[serde(default)]
        preconditions: ObjectPreconditions,
    },
    /// Strip stale controller-owned `.status` from an object.
    StripStatus {
        /// Key of the target object.
        key: ObjectKey,
        /// Strip rules to apply.
        rules: Vec<StatusStripRule>,
        /// Optimistic concurrency preconditions checked before status stripping.
        #[serde(default)]
        preconditions: ObjectPreconditions,
    },
}

/// Durable scrub plan persisted on a fenced target workload so mid-scrub
/// failures replay safely before unfencing.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PersistedFencePlan {
    /// Scrub operations that must complete before unfencing.
    pub actions: Vec<PersistedScrubAction>,
    /// True once all `actions` completed cleanly on the cluster.
    pub scrub_completed: bool,
    /// `Cupel.metadata.generation` that originated this fence plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
    /// Cluster timestamp (epoch seconds) when this fence was placed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fenced_at_secs: Option<u64>,
}

/// Snapshot of a target controller `Deployment`'s annotations, desired replicas,
/// and rollout readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetWorkloadStatus {
    /// Target workload `metadata.uid`.
    pub uid: String,
    /// Target workload `metadata.annotations`.
    pub annotations: BTreeMap<String, String>,
    /// Desired `spec.replicas`.
    pub spec_replicas: i32,
    /// Observed non-terminating pod count (`status.replicas`).
    pub status_replicas: i32,
    /// Observed terminating pod count (`status.terminatingReplicas`, when reported).
    pub terminating_replicas: Option<i32>,
    /// Live Pods owned by this Deployment / its ReplicaSets (including terminating Pods).
    pub live_owned_pods: Option<usize>,
    /// Desired `metadata.generation`.
    pub generation: i64,
    /// Observed `status.observedGeneration`.
    pub observed_generation: i64,
    /// Updated replica count (`status.updatedReplicas`).
    pub updated_replicas: i32,
    /// Available replica count (`status.availableReplicas`).
    pub available_replicas: i32,
}

impl TargetWorkloadStatus {
    /// Returns `true` when the latest rollout generation has reached exact desired replica availability (including surge scale-down).
    #[must_use]
    pub fn is_rollout_complete(&self) -> bool {
        self.observed_generation >= self.generation
            && self.status_replicas == self.spec_replicas
            && self.updated_replicas == self.spec_replicas
            && self.available_replicas == self.spec_replicas
    }

    /// Returns `true` when the scale-down generation has been observed, non-terminating
    /// replica counts are zero, and neither `status.terminatingReplicas` nor owned live
    /// `Pod`s report any terminating Pods remaining.
    #[must_use]
    pub fn are_pods_terminated(&self) -> bool {
        if self.spec_replicas != 0
            || self.observed_generation < self.generation
            || self.status_replicas != 0
            || self.updated_replicas != 0
            || self.available_replicas != 0
        {
            return false;
        }
        if self.terminating_replicas.is_some_and(|t| t > 0) {
            return false;
        }
        if self.live_owned_pods.is_some_and(|n| n > 0) {
            return false;
        }
        self.terminating_replicas == Some(0) || self.live_owned_pods == Some(0)
    }
}

/// Errors returned by [`ClusterPort`] operations.
#[derive(Debug, Error)]
pub enum PortError {
    /// Optimistic concurrency `resourceVersion` or `uid` precondition mismatch.
    #[error("resourceVersion or uid precondition conflict: {0}")]
    Conflict(String),
    /// Referenced Kubernetes object does not exist.
    #[error("object not found: {0}")]
    NotFound(String),
    /// Target controller's ServiceAccount RBAC does not permit this remediation operation.
    #[error("forbidden by target ServiceAccount RBAC: {0}")]
    Forbidden(String),
    /// Invalid or malformed object state.
    #[error("invalid object state: {0}")]
    Invalid(String),
    /// Transient transport or apiserver availability failure (safe to retry).
    #[error("transient cluster transport error: {0}")]
    Transport(String),
    /// Failure originating from the scratch sandbox backend.
    #[error("sandbox error: {0}")]
    Sandbox(#[from] SandboxError),
}

/// Abstract Kubernetes API boundary for `reconcile_cupel`.
pub trait ClusterPort {
    /// Returns the cluster clock timestamp (epoch seconds).
    fn now_secs(&self) -> u64;

    /// Reads the live [`Cupel`] if present.
    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError>;

    /// Patches `metadata.finalizers` using optimistic concurrency (`resource_version`).
    ///
    /// When `deletionTimestamp` is set and `finalizers` becomes empty, the
    /// object is deleted from storage immediately (matching `kube-apiserver`).
    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError>;

    /// Updates `/status` on the [`Cupel`] resource if changed.
    fn update_cupel_status(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError>;

    /// Introspects the target controller workload and its `ServiceAccount` RBAC.
    fn inspect_target(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError>;

    /// Reads current target workload annotations, desired replicas, and rollout status.
    ///
    /// Implementations MUST populate `terminating_replicas` from
    /// `DeploymentStatus.terminatingReplicas` when present and verify live owned
    /// `v1/pods` (`live_owned_pods`, including terminating Pods with
    /// `deletionTimestamp`) whenever `terminating_replicas` is absent or non-zero.
    fn target_workload_status(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<TargetWorkloadStatus, PortError>;

    /// Returns recent observation frames for prod quiescence & oscillation checks.
    fn observation_frames(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
    ) -> Result<Vec<ObservationFrame>, PortError>;

    /// Captures a consistent snapshot of target-related cluster objects scoped
    /// to `footprint` (plus target namespace `coordination.k8s.io/v1` `Lease`s).
    ///
    /// Implementations MUST also include the real `v1/namespaces` (`Namespace`)
    /// objects for every namespace referenced by returned objects (read with
    /// `cupeler`'s own credentials) so `kine` pre-seeding never fails when a
    /// namespaced target lacks `namespaces` RBAC.
    fn snapshot_cluster(
        &self,
        footprint: &DiscoveredFootprint,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError>;

    /// Places a fence (`fenced_by` + `pause_annotation` + optional `fence_plan_json`)
    /// on the target workload while preserving pre-fence `spec.replicas`.
    ///
    /// When `fenced_by` is `Some(owner)`, stores the durable ownership marker
    /// `cupeler.org/fenced-by: <owner>`. Implementations must atomically reject
    /// (`PortError::Conflict`) when the workload is already fenced by another owner
    /// or currently circuit-broken.
    fn apply_target_fence(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        fence_plan_json: Option<&str>,
    ) -> Result<(), PortError>;

    /// Marks the persisted fence plan on the target workload as scrubbed and
    /// ready for unfencing.
    fn mark_target_scrub_completed(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError>;

    /// Removes the fence annotations and restores/restarts the target workload.
    fn unfence_and_restart_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError>;

    /// Triggers a rolling pod bounce via `spec.template.metadata.annotations`.
    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        restart_token: &str,
    ) -> Result<(), PortError>;

    /// Applies the durable circuit-breaker latch (`cupeler.org/circuit-broken`)
    /// attributed to `owner` at `generation` and optionally scales replicas to `0`.
    ///
    /// Implementations must atomically reject (`PortError::Conflict`) when the
    /// workload is currently fenced or circuit-broken by another owner.
    fn circuit_break_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        owner: &str,
        generation: i64,
        allow_scale_zero: bool,
    ) -> Result<(), PortError>;

    /// Clears the durable circuit-breaker latch if owned by `expected_owner` (or
    /// unowned legacy latch), restores pre-break replicas, and restarts pods if active.
    fn clear_circuit_breaker(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        expected_owner: &str,
        restart_token: &str,
    ) -> Result<(), PortError>;

    /// Idempotently deletes an orphaned object while impersonating `target_ref`'s
    /// `ServiceAccount` and enforcing `preconditions`.
    fn delete_object(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError>;

    /// Strips controller-owned `.status` from an object while impersonating
    /// `target_ref`'s `ServiceAccount` and enforcing `preconditions`.
    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError>;
}

/// Watch event queued by [`InMemoryCluster`].
#[derive(Clone, Debug, PartialEq)]
pub enum WatchDelta {
    /// Object created or updated.
    Upsert(Box<Cupel>),
    /// Object removed from etcd storage.
    Deleted {
        /// Object namespace.
        namespace: String,
        /// Object name.
        name: String,
    },
}

/// Simulated target controller `Deployment` metadata and annotations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetWorkloadState {
    /// Target RBAC and container introspection data.
    pub info: ControllerTargetInfo,
    /// Stable Kubernetes `metadata.uid` of the target `Deployment`.
    pub uid: String,
    /// Deployment `metadata.generation` (defaults to `1` when `<= 0`).
    pub generation: i64,
    /// Current `spec.replicas`.
    pub replicas: i32,
    /// When `true`, at least one terminating pod remains after scaling desired replicas to `0`.
    pub fence_drain_pending: bool,
    /// Explicit simulated `DeploymentStatus.terminatingReplicas` when present.
    pub terminating_replicas: Option<i32>,
    /// Deployment `metadata.annotations`.
    pub annotations: BTreeMap<String, String>,
    /// Pod template annotations (`spec.template.metadata.annotations`).
    pub template_annotations: BTreeMap<String, String>,
    /// True when the workload is currently trapped in a two-controller write war.
    pub write_war_active: bool,
    /// Contested object key during a write war.
    pub contested_key: Option<ObjectKey>,
    /// True while a rollout is still in progress (`observedGeneration < generation`).
    pub rollout_pending: bool,
    /// Extra non-terminating replicas from an old ReplicaSet during a surge rollout.
    pub surge_replicas: i32,
}

/// Deterministic in-memory Kubernetes API server for unit tests and MIP-0003
/// ESR model checking.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InMemoryCluster {
    /// Stored `Cupel` CRs indexed by `(namespace, name)`.
    pub cupels: BTreeMap<(String, String), Cupel>,
    /// Target controller workloads indexed by `(namespace, name)`.
    pub workloads: BTreeMap<(String, String), TargetWorkloadState>,
    /// Target operator cluster objects.
    pub objects: ClusterSnapshot,
    /// Namespaces omitted from automatic `v1/Namespace` injection in `snapshot_cluster` (for failure tests).
    pub unseedable_namespaces: BTreeSet<String>,
    /// Optional explicit observation frames overriding default synthesis.
    pub custom_frames: Option<Vec<ObservationFrame>>,
    /// Ordered `Cupel` watch stream consumed by the controller reflector.
    pub watch_queue: VecDeque<WatchDelta>,
    /// Monotonic `resourceVersion` counter.
    pub rv: u64,
    /// Deterministic simulated cluster clock (epoch seconds).
    pub now_secs: u64,
}

impl InMemoryCluster {
    fn next_rv(&mut self) -> String {
        self.rv += 1;
        self.rv.to_string()
    }

    /// Creates or replaces a `Cupel` spec in the cluster, bumping `generation`
    /// and emitting a watch event.
    pub fn upsert_cupel(&mut self, mut cupel: Cupel) -> Cupel {
        let ns = cupel
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| "default".into());
        let name = cupel.metadata.name.clone().expect("cupel name");
        cupel.metadata.namespace = Some(ns.clone());

        if let Some(existing) = self.cupels.get(&(ns.clone(), name.clone())) {
            let old_gen = existing.metadata.generation.unwrap_or(1);
            let new_gen = if existing.spec != cupel.spec {
                old_gen + 1
            } else {
                old_gen
            };
            cupel.metadata.uid = existing.metadata.uid.clone();
            cupel.metadata.generation = Some(new_gen);
            if cupel.metadata.finalizers.is_none() {
                cupel.metadata.finalizers = existing.metadata.finalizers.clone();
            }
            if cupel.status.is_none() {
                cupel.status = existing.status.clone();
            }
        } else {
            if cupel.metadata.uid.is_none() {
                cupel.metadata.uid = Some(format!("cupel-{ns}-{name}"));
            }
            if cupel.metadata.generation.is_none() {
                cupel.metadata.generation = Some(1);
            }
        }
        cupel.metadata.resource_version = Some(self.next_rv());
        self.cupels.insert((ns, name), cupel.clone());
        self.watch_queue
            .push_back(WatchDelta::Upsert(Box::new(cupel.clone())));
        cupel
    }

    /// Marks a `Cupel` for deletion (or removes it immediately if it has no finalizers).
    pub fn request_delete_cupel(&mut self, ns: &str, name: &str) {
        let key = (ns.to_string(), name.to_string());
        let Some(mut existing) = self.cupels.get(&key).cloned() else {
            return;
        };
        let has_finalizers = existing
            .metadata
            .finalizers
            .as_ref()
            .is_some_and(|f| !f.is_empty());
        if !has_finalizers {
            self.cupels.remove(&key);
            self.watch_queue.push_back(WatchDelta::Deleted {
                namespace: ns.into(),
                name: name.into(),
            });
            return;
        }
        if existing.metadata.deletion_timestamp.is_none() {
            let ts: Time = serde_json::from_value(json!("2026-12-14T12:00:00Z"))
                .expect("valid RFC3339 timestamp");
            existing.metadata.deletion_timestamp = Some(ts);
            existing.metadata.resource_version = Some(self.next_rv());
            self.cupels.insert(key, existing.clone());
            self.watch_queue
                .push_back(WatchDelta::Upsert(Box::new(existing)));
        }
    }

    /// Re-queues an initial `LIST` watch stream for all live `Cupel`s (after restart).
    pub fn enqueue_initial_list(&mut self) {
        self.watch_queue.clear();
        for cupel in self.cupels.values() {
            self.watch_queue
                .push_back(WatchDelta::Upsert(Box::new(cupel.clone())));
        }
    }

    fn workload_mut(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<&mut TargetWorkloadState, PortError> {
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        self.workloads
            .get_mut(&(target_ns.to_string(), target_ref.name.clone()))
            .ok_or_else(|| PortError::NotFound(format!("{target_ns}/{}", target_ref.name)))
    }

    fn workload(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<&TargetWorkloadState, PortError> {
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        self.workloads
            .get(&(target_ns.to_string(), target_ref.name.clone()))
            .ok_or_else(|| PortError::NotFound(format!("{target_ns}/{}", target_ref.name)))
    }

    fn count_live_owned_pods(&self, target_ns: &str, workload_uid: &str) -> usize {
        let rs_uids: BTreeSet<&str> = self
            .objects
            .objects
            .iter()
            .filter(|(k, _)| {
                k.namespace.as_deref() == Some(target_ns)
                    && k.gvr.group == "apps"
                    && k.gvr.resource == "replicasets"
            })
            .filter_map(|(_, rs)| {
                let owned = rs.owner_references().iter().any(|r| r.uid == workload_uid);
                if owned { rs.uid() } else { None }
            })
            .collect();

        self.objects
            .objects
            .iter()
            .filter(|(k, _)| {
                k.namespace.as_deref() == Some(target_ns)
                    && k.gvr.group.is_empty()
                    && k.gvr.resource == "pods"
            })
            .filter(|(_, pod)| {
                pod.owner_references()
                    .iter()
                    .any(|r| r.uid == workload_uid || rs_uids.contains(r.uid.as_str()))
            })
            .count()
    }
}

fn ensure_target_control_ownership(
    annotations: &BTreeMap<String, String>,
    ns: &str,
    target_name: &str,
    requester: Option<&str>,
    acquiring_breaker: bool,
) -> Result<(), PortError> {
    let fence_owner = annotations.get(FENCED_BY_ANNOTATION).map(String::as_str);
    let has_fence = fence_owner.is_some() || annotations.contains_key(FENCE_PLAN_ANNOTATION);
    let breaker_owner = annotations
        .get(CIRCUIT_BROKEN_BY_ANNOTATION)
        .map(String::as_str);
    let has_breaker = annotations
        .get(CIRCUIT_BROKEN_ANNOTATION)
        .map(String::as_str)
        == Some("true")
        || breaker_owner.is_some();

    if !acquiring_breaker {
        if has_breaker {
            return Err(PortError::Conflict(format!(
                "target {ns}/{target_name} already circuit-broken by {}",
                breaker_owner.unwrap_or("<unknown>")
            )));
        }
        if let Some(existing) = fence_owner
            && requester != Some(existing)
        {
            return Err(PortError::Conflict(format!(
                "target {ns}/{target_name} already fenced by {existing}"
            )));
        }
        if has_fence && fence_owner.is_none() && requester.is_some() {
            return Err(PortError::Conflict(format!(
                "target {ns}/{target_name} already fenced"
            )));
        }
        return Ok(());
    }

    if has_fence {
        return Err(PortError::Conflict(format!(
            "target {ns}/{target_name} already fenced by {}",
            fence_owner.unwrap_or("<unknown>")
        )));
    }
    if let Some(existing) = breaker_owner
        && requester != Some(existing)
    {
        return Err(PortError::Conflict(format!(
            "target {ns}/{target_name} already circuit-broken by {existing}"
        )));
    }
    if has_breaker && breaker_owner.is_none() {
        return Err(PortError::Conflict(format!(
            "target {ns}/{target_name} already circuit-broken"
        )));
    }
    Ok(())
}

impl ClusterPort for InMemoryCluster {
    fn now_secs(&self) -> u64 {
        self.now_secs
    }

    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
        Ok(self
            .cupels
            .get(&(ns.to_string(), name.to_string()))
            .cloned())
    }

    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError> {
        let key = (ns.to_string(), name.to_string());
        let existing = self
            .cupels
            .get(&key)
            .ok_or_else(|| PortError::NotFound(format!("{ns}/{name}")))?;
        if let Some(expected_rv) = resource_version
            && existing.metadata.resource_version.as_deref() != Some(expected_rv)
        {
            return Err(PortError::Conflict(format!("{ns}/{name}")));
        }

        let mut updated = existing.clone();
        let next_finalizers = if finalizers.is_empty() {
            None
        } else {
            Some(finalizers)
        };
        if updated.metadata.finalizers == next_finalizers
            && !(updated.metadata.deletion_timestamp.is_some() && next_finalizers.is_none())
        {
            return Ok(updated);
        }

        updated.metadata.finalizers = next_finalizers;
        if updated.metadata.deletion_timestamp.is_some() && updated.metadata.finalizers.is_none() {
            self.cupels.remove(&key);
            self.watch_queue.push_back(WatchDelta::Deleted {
                namespace: ns.into(),
                name: name.into(),
            });
            return Ok(updated);
        }

        updated.metadata.resource_version = Some(self.next_rv());
        self.cupels.insert(key, updated.clone());
        self.watch_queue
            .push_back(WatchDelta::Upsert(Box::new(updated.clone())));
        Ok(updated)
    }

    fn update_cupel_status(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError> {
        let key = (ns.to_string(), name.to_string());
        let existing = self
            .cupels
            .get(&key)
            .ok_or_else(|| PortError::NotFound(format!("{ns}/{name}")))?;
        if let Some(expected_rv) = resource_version
            && existing.metadata.resource_version.as_deref() != Some(expected_rv)
        {
            return Err(PortError::Conflict(format!("{ns}/{name}")));
        }
        if existing.status.as_ref() == Some(&status) {
            return Ok(existing.clone());
        }

        let mut updated = existing.clone();
        updated.status = Some(status);
        updated.metadata.resource_version = Some(self.next_rv());
        self.cupels.insert(key, updated.clone());
        self.watch_queue
            .push_back(WatchDelta::Upsert(Box::new(updated.clone())));
        Ok(updated)
    }

    fn inspect_target(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError> {
        Ok(self.workload(ns, target_ref)?.info.clone())
    }

    fn target_workload_status(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<TargetWorkloadStatus, PortError> {
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let w = self.workload(ns, target_ref)?;
        let base_gen = w.generation.max(1);
        let (generation, observed_generation, updated_replicas, available_replicas) =
            if w.rollout_pending {
                (base_gen.saturating_add(1), base_gen, 0, 0)
            } else {
                (base_gen, base_gen, w.replicas, w.replicas)
            };
        // Kubernetes `DeploymentStatus.replicas` counts *non-terminating* pods only
        // (including surging pods from an older ReplicaSet during rolling updates).
        let status_replicas = w.replicas.saturating_add(w.surge_replicas);
        let owned_pod_objects = self.count_live_owned_pods(target_ns, &w.uid);
        let pending_flag_pods = usize::from(w.fence_drain_pending && w.replicas == 0);
        let live_owned_pods = Some(
            usize::try_from(status_replicas.max(0)).unwrap_or(0)
                + owned_pod_objects
                + pending_flag_pods,
        );
        Ok(TargetWorkloadStatus {
            uid: w.uid.clone(),
            annotations: w.annotations.clone(),
            spec_replicas: w.replicas,
            status_replicas,
            terminating_replicas: w.terminating_replicas,
            live_owned_pods,
            generation,
            observed_generation,
            updated_replicas,
            available_replicas,
        })
    }

    fn observation_frames(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
    ) -> Result<Vec<ObservationFrame>, PortError> {
        if let Some(frames) = &self.custom_frames {
            return Ok(frames.clone());
        }
        let w = self.workload(ns, target_ref)?;
        if w.write_war_active
            && w.replicas > 0
            && w.annotations
                .get(CIRCUIT_BROKEN_ANNOTATION)
                .map(String::as_str)
                != Some("true")
            && let Some(key) = &w.contested_key
        {
            let base = since_ts.unwrap_or(self.now_secs);
            let target_mgr = if w.info.deployment_name.is_empty() {
                "target-controller"
            } else {
                w.info.deployment_name.as_str()
            };
            return Ok([0u64, 1, 2, 3]
                .into_iter()
                .map(|offset| {
                    let mgr = if offset % 2 == 0 {
                        target_mgr
                    } else {
                        "rival-controller"
                    };
                    ObservationFrame {
                        timestamp_secs: base.saturating_add(offset),
                        versions: BTreeMap::from([(
                            key.clone(),
                            ObjectVersionSample {
                                generation: Some(1),
                                resource_version: format!("{}", 100 + offset),
                                last_manager: Some(mgr.into()),
                                field_owners: BTreeMap::from([("f:spec".into(), mgr.into())]),
                            },
                        )]),
                    }
                })
                .collect());
        }

        let versions: BTreeMap<ObjectKey, ObjectVersionSample> = self
            .objects
            .objects
            .iter()
            .filter(|(k, _)| footprint.allows_any(k))
            .map(|(k, o)| {
                (
                    k.clone(),
                    ObjectVersionSample {
                        generation: o.generation(),
                        resource_version: o.resource_version().unwrap_or("1").to_string(),
                        last_manager: o.managers().next().map(ToString::to_string),
                        field_owners: o.managed_field_path_owners(),
                    },
                )
            })
            .collect();

        let timestamps: BTreeSet<u64> = if self.now_secs == 0 {
            BTreeSet::from([0, 60])
        } else {
            let mut ts = BTreeSet::from([
                0,
                self.now_secs.saturating_sub(60),
                self.now_secs.saturating_sub(30),
                self.now_secs,
            ]);
            if let Some(s) = since_ts
                && s <= self.now_secs
            {
                ts.insert(s);
            }
            ts
        };

        Ok(timestamps
            .into_iter()
            .map(|timestamp_secs| ObservationFrame {
                timestamp_secs,
                versions: versions.clone(),
            })
            .collect())
    }

    fn snapshot_cluster(
        &self,
        footprint: &DiscoveredFootprint,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError> {
        let mut snap = ClusterSnapshot::default();
        for (key, obj) in &self.objects.objects {
            let is_target_lease = key.gvr.group == "coordination.k8s.io"
                && key.gvr.resource == "leases"
                && key.namespace.as_deref() == Some(target_ns);
            if footprint.allows_any(key) || is_target_lease {
                snap.insert(obj.clone());
            }
        }

        let referenced_namespaces: BTreeSet<String> = snap
            .objects
            .keys()
            .filter_map(|k| k.namespace.clone())
            .collect();
        let ns_gvr = GvrSelector {
            group: String::new(),
            version: "v1".into(),
            resource: "namespaces".into(),
        };
        for ns in referenced_namespaces {
            let ns_key = ObjectKey::cluster(ns_gvr.clone(), &ns);
            if self.unseedable_namespaces.contains(&ns) {
                snap.remove(&ns_key);
                continue;
            }
            if !snap.objects.contains_key(&ns_key) {
                if let Some(existing_ns) = self.objects.get(&ns_key) {
                    snap.insert(existing_ns.clone());
                } else {
                    snap.insert(StoredObject::new(
                        ns_key,
                        json!({
                            "apiVersion": "v1",
                            "kind": "Namespace",
                            "metadata": {
                                "name": ns,
                                "uid": format!("ns-uid-{ns}"),
                                "resourceVersion": "1",
                                "generation": 1
                            }
                        }),
                    ));
                }
            }
        }
        Ok(snap)
    }

    fn apply_target_fence(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        fence_plan_json: Option<&str>,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        ensure_target_control_ownership(&w.annotations, ns, &target_ref.name, fenced_by, false)?;
        if !w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION) {
            w.annotations
                .insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), w.replicas.to_string());
        }
        w.annotations.insert(pause_annotation.into(), "true".into());
        if let Some(owner) = fenced_by {
            w.annotations
                .insert(FENCED_BY_ANNOTATION.into(), owner.into());
        }
        if let Some(plan) = fence_plan_json {
            w.annotations
                .insert(FENCE_PLAN_ANNOTATION.into(), plan.into());
        }
        w.replicas = 0;
        w.surge_replicas = 0;
        Ok(())
    }

    fn mark_target_scrub_completed(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        if let Some(expected_owner) = fenced_by
            && w.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str) != Some(expected_owner)
        {
            return Ok(());
        }
        let mut plan = w
            .annotations
            .get(FENCE_PLAN_ANNOTATION)
            .and_then(|raw| serde_json::from_str::<PersistedFencePlan>(raw).ok())
            .unwrap_or(PersistedFencePlan {
                actions: Vec::new(),
                scrub_completed: true,
                generation: None,
                fenced_at_secs: None,
            });
        plan.scrub_completed = true;
        if let Ok(encoded) = serde_json::to_string(&plan) {
            w.annotations.insert(FENCE_PLAN_ANNOTATION.into(), encoded);
        }
        Ok(())
    }

    fn unfence_and_restart_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        if let Some(expected_owner) = fenced_by {
            if w.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str) != Some(expected_owner) {
                return Ok(());
            }
            w.annotations.remove(FENCED_BY_ANNOTATION);
        }
        w.annotations.remove(pause_annotation);
        w.annotations.remove(FENCE_PLAN_ANNOTATION);
        if let Some(prev) = w.annotations.remove(PRE_FENCE_REPLICAS_ANNOTATION) {
            if let Ok(parsed) = prev.parse::<i32>() {
                w.replicas = parsed;
            }
        } else if w.replicas == 0 {
            w.replicas = 1;
        }
        w.fence_drain_pending = false;
        w.terminating_replicas = None;
        if w.replicas > 0 {
            w.template_annotations
                .insert(RESTARTED_GEN_ANNOTATION.into(), restart_token.into());
        }
        Ok(())
    }

    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        restart_token: &str,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        w.template_annotations
            .insert(RESTARTED_GEN_ANNOTATION.into(), restart_token.into());
        Ok(())
    }

    fn circuit_break_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        owner: &str,
        generation: i64,
        allow_scale_zero: bool,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        ensure_target_control_ownership(&w.annotations, ns, &target_ref.name, Some(owner), true)?;
        if !w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION) {
            w.annotations
                .insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), w.replicas.to_string());
        }
        w.annotations
            .insert(CIRCUIT_BROKEN_ANNOTATION.into(), "true".into());
        w.annotations
            .insert(CIRCUIT_BROKEN_BY_ANNOTATION.into(), owner.into());
        w.annotations
            .insert(CIRCUIT_BROKEN_GEN_ANNOTATION.into(), generation.to_string());
        w.annotations.insert(pause_annotation.into(), "true".into());
        if allow_scale_zero {
            w.replicas = 0;
            w.surge_replicas = 0;
        }
        Ok(())
    }

    fn clear_circuit_breaker(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        expected_owner: &str,
        restart_token: &str,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        if let Some(actual_owner) = w.annotations.get(CIRCUIT_BROKEN_BY_ANNOTATION)
            && actual_owner != expected_owner
        {
            return Ok(());
        }
        if !w.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION)
            && !w.annotations.contains_key(CIRCUIT_BROKEN_BY_ANNOTATION)
        {
            return Ok(());
        }
        w.annotations.remove(CIRCUIT_BROKEN_ANNOTATION);
        w.annotations.remove(CIRCUIT_BROKEN_BY_ANNOTATION);
        w.annotations.remove(CIRCUIT_BROKEN_GEN_ANNOTATION);
        w.annotations.remove(pause_annotation);
        if let Some(prev) = w.annotations.remove(PRE_FENCE_REPLICAS_ANNOTATION) {
            if let Ok(parsed) = prev.parse::<i32>() {
                w.replicas = parsed;
            }
        } else if w.replicas == 0 {
            w.replicas = 1;
        }
        if w.replicas > 0 {
            w.template_annotations
                .insert(RESTARTED_GEN_ANNOTATION.into(), restart_token.into());
        }
        Ok(())
    }

    fn delete_object(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        let info = &self.workload(target_ns, target_ref)?.info;
        if !info.allows_gvr(
            &key.gvr,
            key.namespace.as_deref(),
            &["delete", "deletecollection"],
            None,
        ) {
            return Err(PortError::Forbidden(key.to_string()));
        }
        let Some(obj) = self.objects.get(key) else {
            return Ok(());
        };
        if let Some(expected_uid) = &preconditions.uid
            && obj.uid() != Some(expected_uid.as_str())
        {
            return Err(PortError::Conflict(format!(
                "uid mismatch deleting {key}: expected {expected_uid}"
            )));
        }
        if let Some(expected_rv) = &preconditions.resource_version
            && obj.resource_version() != Some(expected_rv.as_str())
        {
            return Err(PortError::Conflict(format!(
                "resourceVersion mismatch deleting {key}: expected {expected_rv}"
            )));
        }
        self.objects.remove(key);
        Ok(())
    }

    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        let allowed = {
            let info = &self.workload(target_ns, target_ref)?.info;
            info.allows_gvr(
                &key.gvr,
                key.namespace.as_deref(),
                &["update", "patch"],
                Some("status"),
            ) || info.allows_gvr(
                &key.gvr,
                key.namespace.as_deref(),
                &["update", "patch"],
                None,
            )
        };
        if !allowed {
            return Err(PortError::Forbidden(key.to_string()));
        }

        let Some(obj) = self.objects.objects.get(key) else {
            return Ok(());
        };
        if let Some(expected_uid) = &preconditions.uid
            && obj.uid() != Some(expected_uid.as_str())
        {
            return Err(PortError::Conflict(format!(
                "uid mismatch stripping status on {key}: expected {expected_uid}"
            )));
        }
        let mut candidate = obj.raw.clone();
        let mut changed = false;
        for rule in rules {
            changed |= apply_status_strip_rule(&mut candidate, rule);
        }
        if !changed {
            return Ok(());
        }
        if let Some(expected_rv) = &preconditions.resource_version
            && obj.resource_version() != Some(expected_rv.as_str())
        {
            return Err(PortError::Conflict(format!(
                "resourceVersion mismatch stripping status on {key}: expected {expected_rv}"
            )));
        }

        let next = self.next_rv();
        if let Some(obj_mut) = self.objects.objects.get_mut(key) {
            obj_mut.raw = candidate;
            if let Some(meta) = obj_mut
                .raw
                .get_mut("metadata")
                .and_then(|m| m.as_object_mut())
            {
                meta.insert("resourceVersion".into(), json!(next));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_zero() -> TargetWorkloadStatus {
        TargetWorkloadStatus {
            uid: "dep-1".into(),
            annotations: BTreeMap::new(),
            spec_replicas: 0,
            status_replicas: 0,
            terminating_replicas: None,
            live_owned_pods: Some(0),
            generation: 2,
            observed_generation: 2,
            updated_replicas: 0,
            available_replicas: 0,
        }
    }

    #[test]
    fn are_pods_terminated_checks_generation_terminating_replicas_and_owned_pods() {
        let mut st = status_zero();
        assert!(st.are_pods_terminated());

        // Scale-down generation not yet observed by deployment controller.
        st.observed_generation = 1;
        assert!(!st.are_pods_terminated());
        st.observed_generation = 2;

        // status.replicas == 0, terminatingReplicas absent, but live owned Pod still present.
        st.live_owned_pods = Some(1);
        assert!(!st.are_pods_terminated());
        st.live_owned_pods = None;

        // Fail closed when neither terminatingReplicas nor live_owned_pods confirms 0.
        assert!(!st.are_pods_terminated());

        // terminatingReplicas == Some(1) waits even when owned Pods are not separately listed.
        st.terminating_replicas = Some(1);
        assert!(!st.are_pods_terminated());

        // terminatingReplicas == Some(0) confirms drain with live_owned_pods == None.
        st.terminating_replicas = Some(0);
        assert!(st.are_pods_terminated());
    }

    #[test]
    fn is_rollout_complete_waits_for_surge_scale_down() {
        let mut st = status_zero();
        st.spec_replicas = 1;
        st.status_replicas = 2;
        st.updated_replicas = 1;
        st.available_replicas = 1;
        assert!(!st.is_rollout_complete());

        st.status_replicas = 1;
        assert!(st.is_rollout_complete());
    }

    #[test]
    fn fence_and_circuit_breaker_enforce_mutual_exclusion() {
        let target_ref = TargetRef {
            api_version: "apps/v1".into(),
            kind: "Deployment".into(),
            name: "op".into(),
            namespace: None,
        };
        let mut cluster = InMemoryCluster::default();
        cluster.workloads.insert(
            ("ns".into(), "op".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo::default(),
                uid: "u1".into(),
                generation: 1,
                replicas: 2,
                fence_drain_pending: false,
                terminating_replicas: None,
                annotations: BTreeMap::new(),
                template_annotations: BTreeMap::new(),
                write_war_active: false,
                contested_key: None,
                rollout_pending: false,
                surge_replicas: 0,
            },
        );

        cluster
            .apply_target_fence("ns", &target_ref, "pause", Some("ns/a"), None)
            .expect("fence by a");
        assert!(matches!(
            cluster.circuit_break_target("ns", &target_ref, "pause", "ns/b", 1, true),
            Err(PortError::Conflict(_))
        ));

        cluster
            .unfence_and_restart_target("ns", &target_ref, "pause", Some("ns/a"), "tok1")
            .expect("unfence a");

        cluster
            .circuit_break_target("ns", &target_ref, "pause", "ns/b", 1, true)
            .expect("break by b");
        assert!(matches!(
            cluster.apply_target_fence("ns", &target_ref, "pause", Some("ns/a"), None),
            Err(PortError::Conflict(_))
        ));
    }
}
