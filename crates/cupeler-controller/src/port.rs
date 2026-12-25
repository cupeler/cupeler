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
    /// Assay identifier that produced this remediation fence plan (used as the
    /// durable attempt-accounting receipt key across unfence/status restarts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assay_id: Option<String>,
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
    /// Expected target `Deployment.metadata.uid` recorded when the fence plan was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_uid: Option<String>,
    /// Expected post-fence target `Deployment.metadata.generation` recorded when the fence plan was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_generation: Option<i64>,
}

impl PersistedFencePlan {
    /// Returns `true` when all fields required to safely enforce drain timeout,
    /// generation matching, target identity verification, and durable attempt
    /// accounting are present.
    #[must_use]
    pub fn is_complete_for_resume(&self) -> bool {
        self.generation.is_some()
            && self.fenced_at_secs.is_some()
            && self
                .assay_id
                .as_deref()
                .is_some_and(|id| !id.trim().is_empty())
            && self
                .target_uid
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
            && self.target_generation.is_some_and(|g| g >= 1)
    }
}

/// Expected target `Deployment` identity and generation precondition binding a
/// conditional workload mutation (`apply_target_fence`, `bounce_target_pods`,
/// `circuit_break_target`) to the exact workload instance that was assayed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetExpectedRevision {
    /// Expected `Deployment.metadata.uid`.
    pub uid: String,
    /// Expected `Deployment.metadata.generation`.
    pub generation: i64,
}

impl TargetExpectedRevision {
    /// Creates a [`TargetExpectedRevision`] for `uid` and `generation`.
    #[must_use]
    pub fn new(uid: impl Into<String>, generation: i64) -> Self {
        Self {
            uid: uid.into(),
            generation,
        }
    }

    /// Extracts the expected identity and generation from `status`.
    #[must_use]
    pub fn from_status(status: &TargetWorkloadStatus) -> Self {
        Self {
            uid: status.uid.clone(),
            generation: status.generation,
        }
    }
}

/// Precondition binding a fenced scrub action (`delete_object` /
/// `strip_object_status`) to the exact drained target `Deployment` and active
/// fence ownership verified before executing the mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubTargetGuard {
    /// Expected drained `Deployment` `uid` and `generation`.
    pub expected: TargetExpectedRevision,
    /// Expected `cupeler.org/fenced-by` owner tag (`<cupel_ns>/<cupel_name>`).
    pub fenced_by: String,
    /// Optional expected `assayId` recorded in `cupeler.org/fence-plan`.
    pub assay_id: Option<String>,
}

/// Snapshot of a target controller `Deployment`'s annotations, desired replicas,
/// and rollout readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetWorkloadStatus {
    /// Target workload `metadata.uid`.
    pub uid: String,
    /// Target workload `metadata.annotations`.
    pub annotations: BTreeMap<String, String>,
    /// Current `spec.template.metadata.annotations["cupeler.org/restarted-generation"]`,
    /// used to reconcile write-ahead `BounceTargetPods` intents after restarts or status conflicts.
    pub restarted_generation: Option<String>,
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
    /// Returns `true` when the latest rollout generation has been observed,
    /// all desired replicas are updated to the current template, and no old
    /// surge or terminating pods remain—without requiring every replica to be
    /// `available`, so a partially degraded or crash-looping operator can
    /// still be assayed outside a post-remediation settle window.
    #[must_use]
    pub fn is_rollout_progressed(&self) -> bool {
        let desired = usize::try_from(self.spec_replicas.max(0)).unwrap_or(0);
        self.observed_generation >= self.generation
            && self.status_replicas == self.spec_replicas
            && self.updated_replicas == self.spec_replicas
            && !self.terminating_replicas.is_some_and(|t| t > 0)
            && !self.live_owned_pods.is_some_and(|n| n > desired)
    }

    /// Returns `true` when the latest rollout generation has reached exact
    /// desired replica availability and no old surge or terminating pods remain.
    #[must_use]
    pub fn is_rollout_complete(&self) -> bool {
        self.is_rollout_progressed() && self.available_replicas == self.spec_replicas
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

    /// Returns recent observation frames for prod quiescence & oscillation checks,
    /// sizing scope-cache retention to cover `quiet_period_secs`.
    fn observation_frames_with_quiet_period(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
        quiet_period_secs: u64,
    ) -> Result<Vec<ObservationFrame>, PortError> {
        let _ = quiet_period_secs;
        self.observation_frames(ns, target_ref, footprint, since_ts)
    }

    /// Captures a consistent snapshot of target-related cluster objects scoped
    /// to `footprint` (plus target namespace `coordination.k8s.io/v1` `Lease`s).
    ///
    /// Implementations MUST also include the real `v1/namespaces` (`Namespace`)
    /// objects for every namespace referenced by returned objects AND
    /// unconditionally for `target_ns` (when non-empty), read with `cupeler`'s
    /// own credentials so `kine` pre-seeding and shadow writes/leases in
    /// `target_ns` never fail when `snap.objects` has zero objects in
    /// `target_ns` or a namespaced target lacks `namespaces` RBAC.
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
    /// (`PortError::Conflict`) when the workload's `uid` or `generation` no longer
    /// matches `expected`, or when the workload is already fenced by another owner
    /// or currently circuit-broken.
    #[allow(clippy::too_many_arguments)]
    fn apply_target_fence(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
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
    ///
    /// Implementations must atomically reject (`PortError::Conflict`) when the
    /// workload's `uid` or `generation` no longer matches `expected`.
    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        restart_token: &str,
    ) -> Result<(), PortError>;

    /// Applies the durable circuit-breaker latch (`cupeler.org/circuit-broken`)
    /// attributed to `owner` at `generation` and optionally scales replicas to `0`.
    ///
    /// Implementations must atomically reject (`PortError::Conflict`) when the
    /// workload's `uid` or `generation` no longer matches `expected`, or when the
    /// workload is currently fenced or circuit-broken by another owner.
    #[allow(clippy::too_many_arguments)]
    fn circuit_break_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        owner: &str,
        generation: i64,
        allow_scale_zero: bool,
    ) -> Result<(), PortError>;

    /// Clears the durable circuit-breaker latch ONLY if attributed to
    /// `expected_owner`, restores pre-break replicas, and restarts pods if active.
    /// Unowned/manual latches are never cleared.
    fn clear_circuit_breaker(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        expected_owner: &str,
        restart_token: &str,
    ) -> Result<(), PortError>;

    /// Idempotently deletes an orphaned object while impersonating `target_ref`'s
    /// `ServiceAccount`, verifying `guard` still matches the drained fenced
    /// target, and enforcing `preconditions`.
    ///
    /// If an object matching `preconditions.uid` already carries
    /// `metadata.deletionTimestamp` (because a prior `DELETE` succeeded and a
    /// finalizer is holding removal), implementations MUST treat the retry as
    /// idempotent `Ok(())` rather than failing on a bumped `resourceVersion`.
    fn delete_object(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError>;

    /// Strips controller-owned `.status` from an object while impersonating
    /// `target_ref`'s `ServiceAccount`, verifying `guard` still matches the
    /// drained fenced target, and enforcing `preconditions`.
    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError>;

    /// Fetches the live target `Deployment` manifest for cloning into a
    /// scratch sandbox shadow Pod.
    fn target_deployment(
        &self,
        _ns: &str,
        _target_ref: &TargetRef,
    ) -> Result<Option<std::sync::Arc<k8s_openapi::api::apps::v1::Deployment>>, PortError> {
        Ok(None)
    }

    /// Fetches `apiextensions.k8s.io/v1` `CustomResourceDefinition` manifests
    /// required to pre-seed custom resources referenced by `gvrs` into `kine`.
    fn crd_manifests_for_gvrs(
        &self,
        _gvrs: &BTreeSet<GvrSelector>,
    ) -> Result<Vec<serde_json::Value>, PortError> {
        Ok(Vec::new())
    }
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
    /// Replicas that are updated/non-terminating but currently unavailable (e.g. crash-looping or unschedulable).
    pub unavailable_replicas: i32,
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
        validate_target_ref(target_ref)?;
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
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        self.workloads
            .get(&(target_ns.to_string(), target_ref.name.clone()))
            .ok_or_else(|| PortError::NotFound(format!("{target_ns}/{}", target_ref.name)))
    }

    fn count_live_owned_pods(&self, target_ns: &str, workload_uid: &str) -> (usize, usize) {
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

        let mut running = 0usize;
        let mut terminating = 0usize;
        for (k, pod) in &self.objects.objects {
            if k.namespace.as_deref() == Some(target_ns)
                && k.gvr.group.is_empty()
                && k.gvr.resource == "pods"
                && pod
                    .owner_references()
                    .iter()
                    .any(|r| r.uid == workload_uid || rs_uids.contains(r.uid.as_str()))
            {
                let is_terminating = pod
                    .raw
                    .pointer("/metadata/deletionTimestamp")
                    .is_some_and(|v| !v.is_null());
                if is_terminating {
                    terminating += 1;
                } else {
                    running += 1;
                }
            }
        }
        (running, terminating)
    }
}

pub(crate) fn validate_target_ref(target_ref: &TargetRef) -> Result<(), PortError> {
    if !target_ref.is_supported_deployment() {
        return Err(PortError::Invalid(format!(
            "unsupported targetRef {}/{} {:?}",
            target_ref.api_version, target_ref.kind, target_ref.name
        )));
    }
    Ok(())
}

fn effective_workload_generation(w: &TargetWorkloadState) -> i64 {
    let base = w.generation.max(1);
    if w.rollout_pending {
        base.saturating_add(1)
    } else {
        base
    }
}

fn verify_expected_target(
    w: &TargetWorkloadState,
    ns: &str,
    target_name: &str,
    expected: &TargetExpectedRevision,
) -> Result<(), PortError> {
    let actual_gen = effective_workload_generation(w);
    if w.uid != expected.uid || actual_gen != expected.generation {
        return Err(PortError::Conflict(format!(
            "target {ns}/{target_name} changed before write: expected uid={} generation={}, actual uid={} generation={}",
            expected.uid, expected.generation, w.uid, actual_gen
        )));
    }
    Ok(())
}

fn restore_pre_fence_replicas(w: &mut TargetWorkloadState) -> bool {
    let before = w.replicas;
    match w
        .annotations
        .remove(PRE_FENCE_REPLICAS_ANNOTATION)
        .and_then(|prev| prev.parse::<i32>().ok())
        .filter(|&r| r >= 0)
    {
        Some(parsed) => w.replicas = parsed,
        None if w.replicas <= 0 => w.replicas = 1,
        None => {}
    }
    w.replicas != before
}

pub(crate) fn ensure_target_not_fenced_or_circuit_broken(
    annotations: &BTreeMap<String, String>,
    ns: &str,
    target_name: &str,
) -> Result<(), PortError> {
    let has_fence = annotations.contains_key(FENCED_BY_ANNOTATION)
        || annotations.contains_key(FENCE_PLAN_ANNOTATION);
    let has_breaker = annotations
        .get(CIRCUIT_BROKEN_ANNOTATION)
        .map(String::as_str)
        == Some("true")
        || annotations.contains_key(CIRCUIT_BROKEN_BY_ANNOTATION);
    if has_fence || has_breaker {
        return Err(PortError::Conflict(format!(
            "target {ns}/{target_name} is fenced or circuit-broken before bounce"
        )));
    }
    Ok(())
}

pub(crate) fn ensure_target_control_ownership(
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

fn verify_scrub_target_guard(
    w: &TargetWorkloadState,
    target_ns: &str,
    target_name: &str,
    guard: &ScrubTargetGuard,
) -> Result<(), PortError> {
    verify_expected_target(w, target_ns, target_name, &guard.expected)?;
    if w.replicas != 0 {
        return Err(PortError::Conflict(format!(
            "target {target_ns}/{target_name} is not scaled to zero before scrub (replicas={})",
            w.replicas
        )));
    }
    if w.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str) != Some(guard.fenced_by.as_str())
    {
        return Err(PortError::Conflict(format!(
            "target {target_ns}/{target_name} is no longer fenced by {}",
            guard.fenced_by
        )));
    }
    if let Some(expected_assay) = guard.assay_id.as_deref() {
        let actual_assay = w
            .annotations
            .get(FENCE_PLAN_ANNOTATION)
            .and_then(|raw| serde_json::from_str::<PersistedFencePlan>(raw).ok())
            .and_then(|p| p.assay_id);
        if actual_assay.as_deref() != Some(expected_assay) {
            return Err(PortError::Conflict(format!(
                "target {target_ns}/{target_name} fence plan assayId mismatch: expected {expected_assay}, actual {actual_assay:?}"
            )));
        }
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
        let generation = effective_workload_generation(w);
        let (observed_generation, updated_replicas, available_replicas) = if w.rollout_pending {
            (base_gen, 0, 0)
        } else {
            (
                base_gen,
                w.replicas,
                w.replicas.saturating_sub(w.unavailable_replicas).max(0),
            )
        };
        // Kubernetes `DeploymentStatus.replicas` counts *non-terminating* pods only
        // (including surging pods from an older ReplicaSet during rolling updates).
        let status_replicas = w.replicas.saturating_add(w.surge_replicas);
        let (running_pod_objects, terminating_pod_objects) =
            self.count_live_owned_pods(target_ns, &w.uid);
        let pending_flag_pods = usize::from(w.fence_drain_pending && w.replicas == 0);
        let non_terminating = usize::try_from(status_replicas.max(0)).unwrap_or(0);
        let live_owned_pods = Some(
            non_terminating.max(running_pod_objects) + terminating_pod_objects + pending_flag_pods,
        );
        Ok(TargetWorkloadStatus {
            uid: w.uid.clone(),
            annotations: w.annotations.clone(),
            restarted_generation: w
                .template_annotations
                .get(RESTARTED_GEN_ANNOTATION)
                .cloned(),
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

        let mut referenced_namespaces: BTreeSet<String> = snap
            .objects
            .keys()
            .filter_map(|k| k.namespace.clone())
            .collect();
        if !target_ns.is_empty() {
            referenced_namespaces.insert(target_ns.to_string());
        }
        for scope in footprint.creatable_output_scopes.values() {
            if let cupeler_core::discovery::ResourceScope::Namespaces(ns_set) = scope {
                for ns in ns_set {
                    if !ns.is_empty() {
                        referenced_namespaces.insert(ns.clone());
                    }
                }
            }
        }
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
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        fence_plan_json: Option<&str>,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        verify_expected_target(w, ns, &target_ref.name, expected)?;
        ensure_target_control_ownership(&w.annotations, ns, &target_ref.name, fenced_by, false)?;
        let mut changed = false;
        if !w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION) {
            w.annotations
                .insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), w.replicas.to_string());
            changed = true;
        }
        changed |= w
            .annotations
            .insert(pause_annotation.into(), "true".into())
            .as_deref()
            != Some("true");
        if let Some(owner) = fenced_by {
            changed |= w
                .annotations
                .insert(FENCED_BY_ANNOTATION.into(), owner.into())
                .as_deref()
                != Some(owner);
        }
        if let Some(plan) = fence_plan_json {
            changed |= w
                .annotations
                .insert(FENCE_PLAN_ANNOTATION.into(), plan.into())
                .as_deref()
                != Some(plan);
        }
        if w.replicas != 0 {
            w.replicas = 0;
            changed = true;
        }
        if changed {
            w.generation = w.generation.max(1).saturating_add(1);
        }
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
                assay_id: None,
                actions: Vec::new(),
                scrub_completed: true,
                generation: None,
                fenced_at_secs: None,
                target_uid: None,
                target_generation: None,
            });
        plan.scrub_completed = true;
        let mut changed = false;
        if let Ok(encoded) = serde_json::to_string(&plan) {
            changed |= w
                .annotations
                .insert(FENCE_PLAN_ANNOTATION.into(), encoded.clone())
                .as_deref()
                != Some(encoded.as_str());
        }
        if changed {
            w.generation = w.generation.max(1).saturating_add(1);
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
        let mut anns_changed = false;
        if let Some(expected_owner) = fenced_by {
            if w.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str) != Some(expected_owner) {
                return Ok(());
            }
            anns_changed |= w.annotations.remove(FENCED_BY_ANNOTATION).is_some();
        }
        anns_changed |= w.annotations.remove(pause_annotation).is_some();
        anns_changed |= w.annotations.remove(FENCE_PLAN_ANNOTATION).is_some();
        anns_changed |= w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION);
        let replicas_changed = restore_pre_fence_replicas(w);
        w.fence_drain_pending = false;
        w.terminating_replicas = None;
        let mut template_changed = false;
        if w.replicas > 0 {
            let prev = w
                .template_annotations
                .insert(RESTARTED_GEN_ANNOTATION.into(), restart_token.into());
            template_changed = prev.as_deref() != Some(restart_token);
        }
        if replicas_changed || anns_changed || template_changed {
            w.generation = w.generation.max(1).saturating_add(1);
        }
        Ok(())
    }

    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        restart_token: &str,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        verify_expected_target(w, ns, &target_ref.name, expected)?;
        ensure_target_not_fenced_or_circuit_broken(&w.annotations, ns, &target_ref.name)?;
        let prev = w
            .template_annotations
            .insert(RESTARTED_GEN_ANNOTATION.into(), restart_token.into());
        if prev.as_deref() != Some(restart_token) {
            w.generation = w.generation.max(1).saturating_add(1);
        }
        Ok(())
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
        let w = self.workload_mut(ns, target_ref)?;
        verify_expected_target(w, ns, &target_ref.name, expected)?;
        ensure_target_control_ownership(&w.annotations, ns, &target_ref.name, Some(owner), true)?;
        let mut changed = false;
        if !w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION) {
            w.annotations
                .insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), w.replicas.to_string());
            changed = true;
        }
        changed |= w
            .annotations
            .insert(CIRCUIT_BROKEN_ANNOTATION.into(), "true".into())
            .as_deref()
            != Some("true");
        changed |= w
            .annotations
            .insert(CIRCUIT_BROKEN_BY_ANNOTATION.into(), owner.into())
            .as_deref()
            != Some(owner);
        let gen_str = generation.to_string();
        changed |= w
            .annotations
            .insert(CIRCUIT_BROKEN_GEN_ANNOTATION.into(), gen_str.clone())
            .as_deref()
            != Some(gen_str.as_str());
        changed |= w
            .annotations
            .insert(pause_annotation.into(), "true".into())
            .as_deref()
            != Some("true");
        if allow_scale_zero {
            if w.replicas != 0 {
                w.replicas = 0;
                changed = true;
            }
            w.surge_replicas = 0;
        }
        if changed {
            w.generation = w.generation.max(1).saturating_add(1);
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
        if w.annotations
            .get(CIRCUIT_BROKEN_BY_ANNOTATION)
            .map(String::as_str)
            != Some(expected_owner)
        {
            return Ok(());
        }
        let mut anns_changed = false;
        anns_changed |= w.annotations.remove(CIRCUIT_BROKEN_ANNOTATION).is_some();
        anns_changed |= w.annotations.remove(CIRCUIT_BROKEN_BY_ANNOTATION).is_some();
        anns_changed |= w
            .annotations
            .remove(CIRCUIT_BROKEN_GEN_ANNOTATION)
            .is_some();
        anns_changed |= w.annotations.remove(pause_annotation).is_some();
        anns_changed |= w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION);
        let replicas_changed = restore_pre_fence_replicas(w);
        let mut template_changed = false;
        if w.replicas > 0 {
            let prev = w
                .template_annotations
                .insert(RESTARTED_GEN_ANNOTATION.into(), restart_token.into());
            template_changed = prev.as_deref() != Some(restart_token);
        }
        if replicas_changed || anns_changed || template_changed {
            w.generation = w.generation.max(1).saturating_add(1);
        }
        Ok(())
    }

    fn delete_object(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        let w = self.workload(target_ns, target_ref)?;
        verify_scrub_target_guard(w, target_ns, &target_ref.name, guard)?;
        if !w.info.can_delete_object(key) {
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
        if obj
            .raw
            .pointer("/metadata/deletionTimestamp")
            .is_some_and(|v| !v.is_null())
        {
            return Ok(());
        }
        if let Some(expected_rv) = &preconditions.resource_version
            && obj.resource_version() != Some(expected_rv.as_str())
        {
            return Err(PortError::Conflict(format!(
                "resourceVersion mismatch deleting {key}: expected {expected_rv}"
            )));
        }
        let has_finalizers = obj
            .raw
            .pointer("/metadata/finalizers")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| !arr.is_empty());
        if has_finalizers {
            let next = self.next_rv();
            if let Some(obj_mut) = self.objects.objects.get_mut(key)
                && let Some(meta) = obj_mut
                    .raw
                    .get_mut("metadata")
                    .and_then(|m| m.as_object_mut())
            {
                meta.insert("deletionTimestamp".into(), json!("2026-12-14T12:00:00Z"));
                meta.insert("resourceVersion".into(), json!(next));
            }
        } else {
            self.objects.remove(key);
        }
        Ok(())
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
        let w = self.workload(target_ns, target_ref)?;
        verify_scrub_target_guard(w, target_ns, &target_ref.name, guard)?;
        if !w.info.can_strip_status(key) {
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
    use cupeler_core::discovery::RbacRule;

    fn status_zero() -> TargetWorkloadStatus {
        TargetWorkloadStatus {
            uid: "dep-1".into(),
            annotations: BTreeMap::new(),
            restarted_generation: None,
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
    fn is_rollout_complete_waits_for_surge_and_terminating_pod_drain() {
        let mut st = status_zero();
        st.spec_replicas = 1;
        st.status_replicas = 2;
        st.updated_replicas = 1;
        st.available_replicas = 1;
        assert!(!st.is_rollout_complete());

        st.status_replicas = 1;
        st.terminating_replicas = Some(1);
        assert!(!st.is_rollout_complete());

        st.terminating_replicas = Some(0);
        st.live_owned_pods = Some(2);
        assert!(!st.is_rollout_complete());

        st.live_owned_pods = Some(1);
        assert!(st.is_rollout_complete());
        assert!(st.is_rollout_progressed());

        // Partially unavailable replica: rollout has progressed, but is not fully available.
        st.spec_replicas = 3;
        st.status_replicas = 3;
        st.updated_replicas = 3;
        st.available_replicas = 2;
        st.live_owned_pods = Some(3);
        assert!(st.is_rollout_progressed());
        assert!(!st.is_rollout_complete());
    }

    #[test]
    fn fence_and_circuit_breaker_enforce_mutual_exclusion_and_expected_revision() {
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
                unavailable_replicas: 0,
            },
        );

        // Stale UID or generation is rejected without modifying the workload.
        assert!(matches!(
            cluster.apply_target_fence(
                "ns",
                &target_ref,
                &TargetExpectedRevision::new("wrong-uid", 1),
                "pause",
                Some("ns/a"),
                None,
            ),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            cluster.bounce_target_pods(
                "ns",
                &target_ref,
                &TargetExpectedRevision::new("u1", 99),
                "tok",
            ),
            Err(PortError::Conflict(_))
        ));
        assert_eq!(cluster.workloads[&("ns".into(), "op".into())].replicas, 2);

        let rev1 = TargetExpectedRevision::from_status(
            &cluster
                .target_workload_status("ns", &target_ref)
                .expect("st"),
        );
        cluster
            .apply_target_fence("ns", &target_ref, &rev1, "pause", Some("ns/a"), None)
            .expect("fence by a");
        let rev_fenced = TargetExpectedRevision::from_status(
            &cluster
                .target_workload_status("ns", &target_ref)
                .expect("st"),
        );
        assert!(matches!(
            cluster.circuit_break_target("ns", &target_ref, &rev_fenced, "pause", "ns/b", 1, true),
            Err(PortError::Conflict(_))
        ));

        cluster
            .unfence_and_restart_target("ns", &target_ref, "pause", Some("ns/a"), "tok1")
            .expect("unfence a");

        let rev_unfence = TargetExpectedRevision::from_status(
            &cluster
                .target_workload_status("ns", &target_ref)
                .expect("st"),
        );
        cluster
            .circuit_break_target("ns", &target_ref, &rev_unfence, "pause", "ns/b", 1, true)
            .expect("break by b");
        let rev_cb = TargetExpectedRevision::from_status(
            &cluster
                .target_workload_status("ns", &target_ref)
                .expect("st"),
        );
        assert!(matches!(
            cluster.apply_target_fence("ns", &target_ref, &rev_cb, "pause", Some("ns/a"), None),
            Err(PortError::Conflict(_))
        ));

        // Unowned manual circuit-breaker latch is never cleared by clear_circuit_breaker.
        cluster
            .workloads
            .get_mut(&("ns".into(), "op".into()))
            .expect("w")
            .annotations
            .remove(CIRCUIT_BROKEN_BY_ANNOTATION);
        cluster
            .clear_circuit_breaker("ns", &target_ref, "pause", "ns/b", "tok2")
            .expect("noop unowned");
        let w_manual = &cluster.workloads[&("ns".into(), "op".into())];
        assert_eq!(w_manual.replicas, 0);
        assert_eq!(
            w_manual
                .annotations
                .get(CIRCUIT_BROKEN_ANNOTATION)
                .map(String::as_str),
            Some("true")
        );

        // Malformed or negative pre-fence-replicas falls back to 1 instead of staying <= 0.
        cluster
            .workloads
            .get_mut(&("ns".into(), "op".into()))
            .expect("w")
            .annotations
            .insert(CIRCUIT_BROKEN_BY_ANNOTATION.into(), "ns/b".into());
        cluster
            .workloads
            .get_mut(&("ns".into(), "op".into()))
            .expect("w")
            .annotations
            .insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), "-3".into());
        cluster
            .clear_circuit_breaker("ns", &target_ref, "pause", "ns/b", "tok3")
            .expect("clear bad pre-fence");
        assert_eq!(cluster.workloads[&("ns".into(), "op".into())].replicas, 1);

        // Invalid targetRef is rejected with PortError::Invalid.
        let bad_ref = TargetRef {
            api_version: "apps/v1".into(),
            kind: "StatefulSet".into(),
            name: "op".into(),
            namespace: None,
        };
        assert!(matches!(
            cluster.target_workload_status("ns", &bad_ref),
            Err(PortError::Invalid(_))
        ));
    }

    #[test]
    fn delete_object_is_idempotent_on_finalizing_object_after_rv_bump() {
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
                info: ControllerTargetInfo {
                    rbac_rules: vec![RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["services".into()],
                        verbs: vec!["delete".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                uid: "u1".into(),
                generation: 1,
                replicas: 0,
                fence_drain_pending: false,
                terminating_replicas: None,
                annotations: BTreeMap::from([
                    (FENCED_BY_ANNOTATION.into(), "ns/cpl".into()),
                    (
                        FENCE_PLAN_ANNOTATION.into(),
                        r#"{"assayId":"a1","actions":[],"scrubCompleted":false,"generation":1,"fencedAtSecs":1}"#.into(),
                    ),
                ]),
                template_annotations: BTreeMap::new(),
                write_war_active: false,
                contested_key: None,
                rollout_pending: false,
                surge_replicas: 0,
                unavailable_replicas: 0,
            },
        );
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "ns", "lb");
        cluster.objects.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "lb",
                    "namespace": "ns",
                    "uid": "svc-1",
                    "resourceVersion": "10",
                    "finalizers": ["service.kubernetes.io/load-balancer-cleanup"]
                }
            }),
        ));
        let pre = ObjectPreconditions {
            uid: Some("svc-1".into()),
            resource_version: Some("10".into()),
        };
        let guard = ScrubTargetGuard {
            expected: TargetExpectedRevision::new("u1", 1),
            fenced_by: "ns/cpl".into(),
            assay_id: Some("a1".into()),
        };

        // First DELETE stamps deletionTimestamp and bumps resourceVersion.
        cluster
            .delete_object("ns", &target_ref, &guard, &svc_key, &pre)
            .expect("first delete");
        let after = cluster.objects.get(&svc_key).expect("still finalizing");
        assert!(after.raw.pointer("/metadata/deletionTimestamp").is_some());
        assert_ne!(after.resource_version(), Some("10"));

        // Retry with original preconditions succeeds idempotently instead of 409 Conflict.
        cluster
            .delete_object("ns", &target_ref, &guard, &svc_key, &pre)
            .expect("idempotent retry");
    }

    #[test]
    fn snapshot_cluster_unconditionally_includes_target_namespace() {
        let mut cluster = InMemoryCluster::default();
        let gc_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gatewayclasses");
        let gc_key = ObjectKey::cluster(gc_gvr.clone(), "minkgw");
        cluster.objects.insert(StoredObject::new(
            gc_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {"name": "minkgw", "uid": "gc-1"}
            }),
        ));

        let mut fp = DiscoveredFootprint::default();
        fp.input_gvrs.insert(gc_gvr.clone());
        fp.input_scopes
            .insert(gc_gvr, cupeler_core::discovery::ResourceScope::Cluster);

        // Zero objects exist in `minkgw-system`, yet `v1/Namespace` `minkgw-system`
        // must still be snapshotted so shadow writes/leases in target_ns succeed.
        let snap = cluster
            .snapshot_cluster(&fp, "minkgw-system")
            .expect("snapshot");
        let target_ns_key =
            ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "minkgw-system");
        assert!(snap.objects.contains_key(&gc_key));
        assert!(
            snap.objects.contains_key(&target_ns_key),
            "target_ns Namespace must be included even with zero objects in target_ns"
        );

        // Unseedable target_ns is still respected so missing-namespace failures can be tested.
        cluster.unseedable_namespaces.insert("minkgw-system".into());
        let snap_unseedable = cluster
            .snapshot_cluster(&fp, "minkgw-system")
            .expect("snapshot unseedable");
        assert!(!snap_unseedable.objects.contains_key(&target_ns_key));
    }

    #[test]
    fn bounce_target_pods_rejects_fenced_and_circuit_broken_targets() {
        let target_ref = TargetRef {
            api_version: "apps/v1".into(),
            kind: "Deployment".into(),
            namespace: Some("apps".into()),
            name: "demo-op".into(),
        };
        let rev = TargetExpectedRevision::new("u1", 1);

        for (label, ann_key, ann_val) in [
            ("fenced-by", FENCED_BY_ANNOTATION, "apps/cupel-a"),
            ("fence-plan", FENCE_PLAN_ANNOTATION, "{}"),
            ("circuit-broken", CIRCUIT_BROKEN_ANNOTATION, "true"),
            (
                "circuit-broken-by",
                CIRCUIT_BROKEN_BY_ANNOTATION,
                "apps/cupel-a",
            ),
        ] {
            let mut cluster = InMemoryCluster::default();
            let mut annotations = BTreeMap::new();
            annotations.insert(ann_key.into(), ann_val.into());
            cluster.workloads.insert(
                ("apps".into(), "demo-op".into()),
                TargetWorkloadState {
                    info: ControllerTargetInfo::default(),
                    uid: "u1".into(),
                    generation: 1,
                    replicas: 1,
                    fence_drain_pending: false,
                    terminating_replicas: None,
                    annotations,
                    template_annotations: BTreeMap::new(),
                    write_war_active: false,
                    contested_key: None,
                    rollout_pending: false,
                    surge_replicas: 0,
                    unavailable_replicas: 0,
                },
            );
            let err = cluster
                .bounce_target_pods("apps", &target_ref, &rev, "tok-blocked")
                .expect_err(&format!("{label} target must reject bounce"));
            assert!(
                matches!(err, PortError::Conflict(_)),
                "expected Conflict for {label}, got {err:?}"
            );
            assert_eq!(
                cluster.workloads[&("apps".into(), "demo-op".into())].generation,
                1,
                "rejected bounce for {label} must not bump generation"
            );
        }
    }

    #[test]
    fn in_memory_cluster_enforces_rv_cas_watch_queue_and_owner_checks() {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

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
                info: ControllerTargetInfo {
                    rbac_rules: vec![RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["services".into()],
                        verbs: vec!["delete".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                uid: "u1".into(),
                generation: 1,
                replicas: 1,
                fence_drain_pending: false,
                terminating_replicas: None,
                annotations: BTreeMap::new(),
                template_annotations: BTreeMap::new(),
                write_war_active: false,
                contested_key: None,
                rollout_pending: false,
                surge_replicas: 0,
                unavailable_replicas: 0,
            },
        );
        let rev = |c: &InMemoryCluster| {
            TargetExpectedRevision::from_status(
                &c.target_workload_status("ns", &target_ref).unwrap(),
            )
        };

        // Conflicting fence owner returns Conflict without overwriting fenced-by.
        let r = rev(&cluster);
        cluster
            .apply_target_fence(
                "ns",
                &target_ref,
                &r,
                DEFAULT_PAUSE_ANNOTATION,
                Some("ns/a"),
                None,
            )
            .expect("fence");
        let r = rev(&cluster);
        assert!(matches!(
            cluster.apply_target_fence(
                "ns",
                &target_ref,
                &r,
                DEFAULT_PAUSE_ANNOTATION,
                Some("ns/b"),
                None,
            ),
            Err(PortError::Conflict(_))
        ));
        assert_eq!(
            cluster.workloads[&("ns".into(), "op".into())]
                .annotations
                .get(FENCED_BY_ANNOTATION)
                .map(String::as_str),
            Some("ns/a")
        );

        // Mismatched unfence owner is a safe no-op leaving replicas == 0.
        cluster
            .unfence_and_restart_target(
                "ns",
                &target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("ns/b"),
                "tok-noop",
            )
            .expect("noop");
        assert_eq!(cluster.workloads[&("ns".into(), "op".into())].replicas, 0);

        // Unfence, circuit-break, then conflicting circuit-break owner returns Conflict.
        cluster
            .unfence_and_restart_target(
                "ns",
                &target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("ns/a"),
                "tok-unfence",
            )
            .expect("unfence");
        let r = rev(&cluster);
        cluster
            .circuit_break_target(
                "ns",
                &target_ref,
                &r,
                DEFAULT_PAUSE_ANNOTATION,
                "ns/a",
                1,
                false,
            )
            .expect("cb");
        let r = rev(&cluster);
        assert!(matches!(
            cluster.circuit_break_target(
                "ns",
                &target_ref,
                &r,
                DEFAULT_PAUSE_ANNOTATION,
                "ns/b",
                1,
                false,
            ),
            Err(PortError::Conflict(_))
        ));

        // enqueue_initial_list, wrong-RV Conflict, and immediate delete without finalizers.
        let cupel = Cupel {
            metadata: ObjectMeta {
                name: Some("cpl".into()),
                namespace: Some("ns".into()),
                ..Default::default()
            },
            spec: cupeler_types::CupelSpec {
                target_ref,
                mode: cupeler_types::AssayMode::Audit,
                schedule_interval_seconds: 300,
                prod_quiet_period_seconds: 30,
                oracle_quiet_period_seconds: 15,
                max_settle_timeout_seconds: 180,
                discovery: Default::default(),
                status_strip: Vec::new(),
                replay_external_status: Default::default(),
                pod_overrides: Default::default(),
                sandbox: Default::default(),
                diff: Default::default(),
                remediation: Default::default(),
            },
            status: None,
        };
        cluster.upsert_cupel(cupel);
        cluster.watch_queue.clear();
        cluster.enqueue_initial_list();
        assert_eq!(cluster.watch_queue.len(), 1);
        assert!(matches!(
            cluster.patch_cupel_finalizers("ns", "cpl", Some("wrong-rv"), vec![]),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            cluster.update_cupel_status("ns", "cpl", Some("wrong-rv"), CupelStatus::default()),
            Err(PortError::Conflict(_))
        ));
        cluster.request_delete_cupel("ns", "cpl");
        assert!(cluster.get_cupel("ns", "cpl").expect("get").is_none());
    }

    #[test]
    fn delete_object_enforces_preconditions_and_target_rbac() {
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
                info: ControllerTargetInfo {
                    rbac_rules: vec![RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["services".into()],
                        verbs: vec!["delete".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                uid: "u1".into(),
                generation: 1,
                replicas: 0,
                fence_drain_pending: false,
                terminating_replicas: None,
                annotations: BTreeMap::from([
                    (FENCED_BY_ANNOTATION.into(), "ns/cpl".into()),
                    (
                        FENCE_PLAN_ANNOTATION.into(),
                        r#"{"assayId":"a1","actions":[],"scrubCompleted":false,"generation":1,"fencedAtSecs":1}"#.into(),
                    ),
                ]),
                template_annotations: BTreeMap::new(),
                write_war_active: false,
                contested_key: None,
                rollout_pending: false,
                surge_replicas: 0,
                unavailable_replicas: 0,
            },
        );
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "orphan");
        cluster.objects.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "orphan",
                    "namespace": "infra",
                    "uid": "uid-1",
                    "resourceVersion": "10"
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        let guard = ScrubTargetGuard {
            expected: TargetExpectedRevision::new("u1", 1),
            fenced_by: "ns/cpl".into(),
            assay_id: Some("a1".into()),
        };

        assert!(matches!(
            cluster.delete_object(
                "ns",
                &target_ref,
                &guard,
                &svc_key,
                &ObjectPreconditions {
                    uid: Some("wrong-uid".into()),
                    resource_version: Some("10".into()),
                },
            ),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            cluster.delete_object(
                "ns",
                &target_ref,
                &guard,
                &svc_key,
                &ObjectPreconditions {
                    uid: Some("uid-1".into()),
                    resource_version: Some("999".into()),
                },
            ),
            Err(PortError::Conflict(_))
        ));
        let sec_key = ObjectKey::namespaced(GvrSelector::core("v1", "secrets"), "infra", "sec");
        assert!(matches!(
            cluster.delete_object(
                "ns",
                &target_ref,
                &guard,
                &sec_key,
                &ObjectPreconditions::default(),
            ),
            Err(PortError::Forbidden(_))
        ));
    }
}
