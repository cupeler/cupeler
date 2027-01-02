//! Bounded MIP-0003 Eventually Stable Reconciliation (ESR) state-space
//! explorer verifying `cupeler`'s own [`reconcile_cupel`] loop.

use std::collections::{BTreeMap, BTreeSet};

use cupeler::{
    DeadlineRelation, EdgeKind, EsrModel, EsrOutcome, EsrReport, EsrViolation, ExploreConfig,
    Inconclusive, RankTable, SmallDiffBucket, StepOutcome, TimestampRelation, explore_model,
    explore_model_with_context,
};
use cupeler_core::canonical::canonicalize_value;
use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint, RbacRule};
use cupeler_core::quiescence::ObservationFrame;
use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::{
    ActiveSandboxInfo, InMemorySandboxBackend, InMemorySandboxEntry, SandboxBackend, SandboxError,
    SandboxRequest, ShadowPollStatus,
};
use cupeler_types::{
    ActiveAssayStatus, ActiveTargetLock, AssayMode, AssaySummary, AssayVerdict, Cupel,
    CupelCondition, CupelPhase, CupelSpec, CupelStatus, DiffPolicy, GvrSelector, ObjectKey,
    PendingBounceStatus, RemediationActionKind, StatusStripRule, TargetRef,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::{Value, json};

use crate::port::{
    CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION, ClusterPort,
    DEFAULT_PAUSE_ANNOTATION, FENCE_PLAN_ANNOTATION, InMemoryCluster, ObjectPreconditions,
    PRE_FENCE_REPLICAS_ANNOTATION, PersistedFencePlan, PersistedScrubAction, PortError,
    RESTARTED_GEN_ANNOTATION, TargetExpectedRevision, TargetWorkloadState, TargetWorkloadStatus,
    WatchDelta,
};
use crate::reconciler::{
    CIRCUIT_BROKEN_ANNOTATION, FENCED_BY_ANNOTATION, MAX_FENCE_DRAIN_WAIT_SECS, ReconcileOutcome,
    reconcile_cupel,
};

const TEST_NS: &str = "minkgw-system";
const TEST_CUPEL: &str = "minkgw";
const TEST_TARGET: &str = "minkgw-controller";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum MutantMode {
    #[default]
    None,
    SkipSandboxTeardown,
    DropDurableFenceOwner,
    RewriteStatusAtRest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum StickyScrubFault {
    Forbidden,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UserAction {
    CreateAudit,
    CreateRemediate,
    SwitchToAudit,
    SwitchToRemediate,
    InjectInvalidSpec,
    RetargetMissingDeployment,
    MutateProdGateway,
    DeleteCupel,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Step {
    User(UserAction),
    InjectWriteFault(u8),
    ControllerRestart,
    ExternalTargetBump,
    SiblingAcquireFence,
    TriggerScheduledAssay,
    WatchCupel,
    ReconcileCupel,
    SandboxAdvance,
    DrainFencedPods,
    CompleteRollout,
    SiblingReleaseFence,
    TimerRequeue,
}

impl Step {
    fn edge_kind(&self) -> EdgeKind {
        match self {
            Self::User(_)
            | Self::InjectWriteFault(_)
            | Self::ControllerRestart
            | Self::ExternalTargetBump
            | Self::SiblingAcquireFence
            | Self::TriggerScheduledAssay => EdgeKind::User,
            Self::TimerRequeue => EdgeKind::SystemTimer,
            Self::WatchCupel
            | Self::ReconcileCupel
            | Self::SandboxAdvance
            | Self::DrainFencedPods
            | Self::CompleteRollout
            | Self::SiblingReleaseFence => EdgeKind::System,
        }
    }
}

/// Deterministic shadow operator model invoked inside the scratch sandbox.
/// Computes the clean output for `seed.objects` (Gateway + TCPRoute -> Service + status).
fn simulate_shadow(seed: &SanitizedSeed) -> ClusterSnapshot {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    let mut out = ClusterSnapshot {
        objects: seed.objects.clone(),
    };

    let gw_key = ObjectKey::namespaced(gw_gvr, "infra", "gw");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");

    if let Some(gw) = seed.objects.get(&gw_key) {
        let gw_uid = gw.uid().unwrap_or("gw-uid").to_string();
        let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");
        out.insert(StoredObject::new(
            svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "gw-svc",
                    "namespace": "infra",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "name": "gw",
                        "uid": gw_uid,
                        "controller": true
                    }],
                    "managedFields": [{
                        "manager": TEST_TARGET,
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:spec": {"f:type": {}, "f:ports": {}}}
                    }]
                },
                "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
            }),
        ));

        if let Some(mut route) = out.get(&route_key).cloned() {
            let status_obj = route
                .raw
                .as_object_mut()
                .expect("object")
                .entry("status")
                .or_insert_with(|| json!({}));
            let parents = status_obj
                .as_object_mut()
                .expect("status object")
                .entry("parents")
                .or_insert_with(|| json!([]));
            if let Some(arr) = parents.as_array_mut() {
                arr.push(json!({
                    "controllerName": "minkgw.io/gw",
                    "parentRef": {"name": "gw", "namespace": "infra"},
                    "conditions": [{"type": "Accepted", "status": "True"}]
                }));
            }
            out.insert(route);
        }
    }

    out
}

/// Thin sandbox backend wrapper delegating provisioning (including
/// [`cupeler_sandbox::kine::validate_seed_namespaces`]) to
/// [`InMemorySandboxBackend::with_simulator`] while supporting
/// [`MutantMode::SkipSandboxTeardown`].
#[derive(Clone, Debug)]
struct ModelSandboxBackend {
    inner: InMemorySandboxBackend,
    mutant: MutantMode,
}

impl Default for ModelSandboxBackend {
    fn default() -> Self {
        Self::new(false)
    }
}

impl ModelSandboxBackend {
    fn new(start_settling: bool) -> Self {
        let mut inner = InMemorySandboxBackend::with_simulator(|req| {
            ShadowPollStatus::Quiescent(simulate_shadow(&req.seed))
        });
        inner.start_settling = start_settling;
        Self {
            inner,
            mutant: MutantMode::None,
        }
    }

    fn with_simulator<F>(start_settling: bool, sim: F) -> Self
    where
        F: Fn(&SandboxRequest) -> ShadowPollStatus + Send + Sync + 'static,
    {
        let mut inner = InMemorySandboxBackend::with_simulator(sim);
        inner.start_settling = start_settling;
        Self {
            inner,
            mutant: MutantMode::None,
        }
    }
}

impl SandboxBackend for ModelSandboxBackend {
    fn ensure_sandbox(
        &mut self,
        req: SandboxRequest,
    ) -> Result<cupeler_sandbox::backend::ActiveSandboxInfo, SandboxError> {
        self.inner.ensure_sandbox(req)
    }

    fn poll_sandbox(&self, assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
        self.inner.poll_sandbox(assay_id)
    }

    fn teardown_sandbox(&mut self, assay_id: &str) -> Result<(), SandboxError> {
        if self.mutant == MutantMode::SkipSandboxTeardown {
            return Ok(());
        }
        self.inner.teardown_sandbox(assay_id)
    }

    fn active_sandboxes(
        &self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<Vec<cupeler_sandbox::backend::ActiveSandboxInfo>, SandboxError> {
        self.inner.active_sandboxes(cupel_ns, cupel_name)
    }

    fn boot_seed(
        &self,
        assay_id: &str,
    ) -> Option<std::sync::Arc<cupeler_core::sanitize::SanitizedSeed>> {
        self.inner.boot_seed(assay_id)
    }
}

/// Model cluster wrapper adding multi-write port fault countdown injection,
/// sticky scrub faults, simulated fence pod-drain lag, and
/// [`MutantMode::DropDurableFenceOwner`] on top of [`InMemoryCluster`].
#[derive(Clone, Debug, Default)]
struct ModelClusterPort {
    inner: InMemoryCluster,
    fail_on_write_nth: Option<u8>,
    sticky_scrub_fault: Option<StickyScrubFault>,
    drain_on_fence: bool,
    hot_loop_active: bool,
    heal_on_bounce: Option<(ObjectKey, StoredObject)>,
    mutant: MutantMode,
}

impl ModelClusterPort {
    fn consume_fault(&mut self) -> Result<(), PortError> {
        if let Some(remaining) = self.fail_on_write_nth {
            if remaining <= 1 {
                self.fail_on_write_nth = None;
                return Err(PortError::Transport(
                    "injected transient port write fault".into(),
                ));
            }
            self.fail_on_write_nth = Some(remaining - 1);
        }
        Ok(())
    }

    fn check_sticky_scrub_fault(&self) -> Result<(), PortError> {
        if let Some(fault) = self.sticky_scrub_fault {
            return Err(match fault {
                StickyScrubFault::Forbidden => {
                    PortError::Forbidden("sticky scrub permission error".into())
                }
                StickyScrubFault::Conflict => {
                    PortError::Conflict("sticky scrub precondition conflict".into())
                }
            });
        }
        Ok(())
    }
}

impl ClusterPort for ModelClusterPort {
    fn now_secs(&self) -> u64 {
        self.inner.now_secs()
    }

    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
        self.inner.get_cupel(ns, name)
    }

    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError> {
        self.consume_fault()?;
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
        self.consume_fault()?;
        self.inner
            .update_cupel_status(ns, name, resource_version, status)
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
        if self.hot_loop_active {
            let route_key = ObjectKey::namespaced(
                GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
                "apps",
                "r",
            );
            let base_ts = since_ts.unwrap_or(self.inner.now_secs);
            return Ok([0u64, 5, 10, 15]
                .into_iter()
                .enumerate()
                .map(|(i, offset)| ObservationFrame {
                    timestamp_secs: base_ts.saturating_add(offset),
                    versions: BTreeMap::from([(
                        route_key.clone(),
                        cupeler_core::quiescence::ObjectVersionSample {
                            generation: Some(1),
                            resource_version: format!("{}", i + 1),
                            last_manager: Some(TEST_TARGET.into()),
                            field_owners: BTreeMap::new(),
                        },
                    )]),
                })
                .collect());
        }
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
        self.consume_fault()?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let prev_replicas = self
            .inner
            .workloads
            .get(&(target_ns.to_string(), target_ref.name.clone()))
            .map_or(0, |w| w.replicas);
        self.inner.apply_target_fence(
            ns,
            target_ref,
            expected,
            pause_annotation,
            fenced_by,
            fence_plan_json,
        )?;
        if self.drain_on_fence
            && prev_replicas > 0
            && let Some(w) = self
                .inner
                .workloads
                .get_mut(&(target_ns.to_string(), target_ref.name.clone()))
        {
            w.fence_drain_pending = true;
        }
        Ok(())
    }

    fn mark_target_scrub_completed(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError> {
        self.consume_fault()?;
        self.inner
            .mark_target_scrub_completed(ns, target_ref, fenced_by)?;
        if self.mutant == MutantMode::DropDurableFenceOwner {
            let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
            if let Some(w) = self
                .inner
                .workloads
                .get_mut(&(target_ns.to_string(), target_ref.name.clone()))
            {
                w.annotations.remove(FENCED_BY_ANNOTATION);
            }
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
        self.consume_fault()?;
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
        self.consume_fault()?;
        self.inner
            .bounce_target_pods(ns, target_ref, expected, restart_token)?;
        if let Some((key, obj)) = self.heal_on_bounce.take() {
            self.inner.objects.objects.insert(key, obj);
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
        self.consume_fault()?;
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
        self.consume_fault()?;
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
        guard: &crate::port::ScrubTargetGuard,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.check_sticky_scrub_fault()?;
        self.consume_fault()?;
        self.inner
            .delete_object(target_ns, target_ref, guard, key, preconditions)
    }

    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &crate::port::ScrubTargetGuard,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.check_sticky_scrub_fault()?;
        self.consume_fault()?;
        self.inner
            .strip_object_status(target_ns, target_ref, guard, key, rules, preconditions)
    }
}

#[derive(Clone, Debug, Default)]
struct ControllerState {
    queued: bool,
    timer_pending: Option<u64>,
    error_retry_pending: bool,
    last_wait_advance_sig: Option<(CupelPhase, String)>,
}

const SIBLING_OWNER: &str = "other/sibling";

#[derive(Clone)]
struct Sim {
    cluster: ModelClusterPort,
    sandboxes: ModelSandboxBackend,
    controller: ControllerState,
    allowed_actions: Vec<UserAction>,
    initial_replicas: i32,
    allow_scale_to_zero_circuit_break: bool,
    max_scrub_ops: usize,
    max_remediation_attempts: u32,
    user_budget: u8,
    restart_budget: u8,
    fault_budget: u8,
    target_bump_budget: u8,
    sibling_budget: u8,
    schedule_ticks_remaining: u8,
    shadow_poll_budget: u8,
    drain_poll_budget: u8,
    sticky_shadow_timeout: bool,
    sticky_drain_stall: bool,
    sticky_rollout_stall: bool,
    sticky_sibling_breaker: bool,
}

fn strip_run_seq_suffix(s: &str) -> String {
    if let Some((prefix, tail)) = s.rsplit_once("-r")
        && !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        format!("{prefix}-r0")
    } else {
        s.to_string()
    }
}

fn normalize_summary_json(summary: &mut serde_json::Map<String, Value>) {
    if let Some(id) = summary.get("assayId").and_then(Value::as_str) {
        summary.insert("assayId".into(), Value::String(strip_run_seq_suffix(id)));
    }
}

fn canonical_cupel_json(c: &Cupel) -> Value {
    let mut v = canonicalize_value(&serde_json::to_value(c).expect("serialize cupel"), false);
    if let Some(st) = v.get_mut("status").and_then(Value::as_object_mut) {
        if st.contains_key("assayRunCounter") {
            st.insert("assayRunCounter".into(), Value::from(0));
        }
        if st.get("nextAssayAtSecs").is_some_and(Value::is_u64) {
            st.insert("nextAssayAtSecs".into(), Value::from(0));
        }
        if st.get("lastRemediationAtSecs").is_some_and(Value::is_u64) {
            st.insert("lastRemediationAtSecs".into(), Value::from(0));
        }
        if let Some(rem_id) = st.get("lastRemediationAssayId").and_then(Value::as_str) {
            st.insert(
                "lastRemediationAssayId".into(),
                Value::String(strip_run_seq_suffix(rem_id)),
            );
        }
        if st
            .get("observedManagersTargetGeneration")
            .is_some_and(Value::is_i64)
        {
            st.insert("observedManagersTargetGeneration".into(), Value::from(0));
        }
        if let Some(active) = st.get_mut("activeAssay").and_then(Value::as_object_mut) {
            normalize_summary_json(active);
            if active.contains_key("runSeq") {
                active.insert("runSeq".into(), Value::from(0));
            }
            if active.get("targetGeneration").is_some_and(Value::is_i64) {
                active.insert("targetGeneration".into(), Value::from(0));
            }
            if let Some(ns) = active.get("sandboxNamespace").and_then(Value::as_str) {
                active.insert(
                    "sandboxNamespace".into(),
                    Value::String(strip_run_seq_suffix(ns)),
                );
            }
        }
        if let Some(last) = st.get_mut("lastAssay").and_then(Value::as_object_mut) {
            normalize_summary_json(last);
        }
    }
    v
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum RvValue<'a> {
    Numeric(u64),
    Other(&'a str),
}

impl<'a> RvValue<'a> {
    fn parse(raw: &'a str) -> Self {
        if !raw.is_empty()
            && raw.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = raw.parse::<u64>()
        {
            Self::Numeric(n)
        } else {
            Self::Other(raw)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum NowBucket {
    Zero,
    Below60(u64),
    AtLeast60,
}

impl NowBucket {
    const fn from_secs(now: u64) -> Self {
        if now == 0 {
            Self::Zero
        } else if now < 60 {
            Self::Below60(now)
        } else {
            Self::AtLeast60
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum TimerPendingKey {
    None,
    ErrorRetry(DeadlineRelation),
    MatchesNextAssay { now_rel: DeadlineRelation },
    MatchesQuietDue { now_rel: DeadlineRelation },
    MatchesRolloutTimeout { now_rel: DeadlineRelation },
    MatchesFenceDrainTimeout { now_rel: DeadlineRelation },
    Other(DeadlineRelation),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AssayIdKey {
    prefix: String,
    gen_exact: Option<i64>,
    run_seq_rank: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ConditionKey {
    type_: String,
    status: String,
    reason: String,
    message: String,
    observed_generation: Option<i64>,
    ltt_rel: TimestampRelation,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ActiveAssayKey {
    assay_id: AssayIdKey,
    run_seq_rank: u32,
    sandbox_namespace: AssayIdKey,
    started_generation: i64,
    target_uid: String,
    target_generation_rank: u32,
    snapshot_digest: String,
    confirmed_field_managers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ActiveTargetLockKey {
    target_namespace: String,
    target_ref: Value,
    pause_annotation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PendingBounceKey {
    assay_id: AssayIdKey,
    generation: i64,
    target_uid: String,
    target_generation_rank: u32,
    attempt_number: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AssaySummaryKey {
    assay_id: AssayIdKey,
    generation: i64,
    verdict_json: Value,
    drift_class_json: Value,
    recommended_action_json: Value,
    divergences_json: Value,
    total_divergences: usize,
    truncated_divergences: usize,
    divergence_counts_json: Value,
    message: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CupelStatusKey {
    observed_generation: Option<i64>,
    phase: u8,
    assay_run_counter_rank: u32,
    active_assay: Option<ActiveAssayKey>,
    active_target_lock: Option<ActiveTargetLockKey>,
    pending_bounce: Option<PendingBounceKey>,
    snapshot_invalidation_count: u32,
    observed_field_managers: Vec<String>,
    observed_managers_target_uid: Option<String>,
    observed_managers_target_generation_rank: u32,
    observed_managers_target_gen_bucket: Option<(SmallDiffBucket, SmallDiffBucket)>,
    discovery_has_wildcard_rbac: bool,
    discovery_has_unversioned_crd: bool,
    last_assay: Option<AssaySummaryKey>,
    next_assay_rel: Option<DeadlineRelation>,
    next_assay_eq_now_plus_interval: Option<bool>,
    last_rem_rel: Option<TimestampRelation>,
    last_remediation_quiet_rel: Option<DeadlineRelation>,
    rollout_wait_rel: Option<TimestampRelation>,
    rollout_wait_timeout_rel: Option<DeadlineRelation>,
    remediation_generation: Option<i64>,
    remediation_attempts: u32,
    last_remediation_assay_id: Option<AssayIdKey>,
    last_remediation_outcome: Option<Value>,
    conditions: Vec<ConditionKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CupelKey {
    name: Option<String>,
    namespace: Option<String>,
    uid: Option<String>,
    generation: Option<i64>,
    rv_rank: u32,
    finalizers: Option<Vec<String>>,
    deletion_timestamp_present: bool,
    spec: Value,
    status: Option<CupelStatusKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ScrubActionKey {
    DeleteObject {
        key: ObjectKey,
        uid: Option<String>,
        rv_rank: u32,
    },
    StripStatus {
        key: ObjectKey,
        rules: Value,
        uid: Option<String>,
        rv_rank: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum FencePlanAnnotationKey {
    Parsed {
        assay_id: Option<AssayIdKey>,
        actions: Vec<ScrubActionKey>,
        scrub_completed: bool,
        generation: Option<i64>,
        fenced_at_rel: Option<TimestampRelation>,
        fenced_drain_rel: Option<DeadlineRelation>,
        target_uid: Option<String>,
        target_generation_rank: u32,
    },
    Raw(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct WorkloadKey {
    info_debug: String,
    uid: String,
    generation_rank: u32,
    replicas: i32,
    fence_drain_pending: bool,
    terminating_replicas: Option<i32>,
    annotations: BTreeMap<String, String>,
    fence_plan: Option<FencePlanAnnotationKey>,
    circuit_broken_gen: Option<i64>,
    template_annotations: BTreeMap<String, String>,
    restarted_gen_token: Option<AssayIdKey>,
    write_war_active: bool,
    contested_key: Option<ObjectKey>,
    rollout_pending: bool,
    surge_replicas: i32,
    unavailable_replicas: i32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum WatchDeltaKey {
    Upsert(Box<CupelKey>),
    Deleted { namespace: String, name: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ShadowPollStatusKey {
    Settling { elapsed_secs: u64 },
    TimedOut { elapsed_secs: u64 },
    Failed { reason: String },
    Quiescent(Vec<(ObjectKey, Value)>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SandboxEntryKey {
    map_key: AssayIdKey,
    assay_id: AssayIdKey,
    run_seq_rank: u32,
    sandbox_namespace: AssayIdKey,
    cupel_ns: String,
    cupel_name: String,
    started_generation: i64,
    target_uid: String,
    target_generation_rank: u32,
    snapshot_digest: String,
    boot_seed_objects: Vec<(ObjectKey, Value)>,
    settling: bool,
    target_status: ShadowPollStatusKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ControllerStateKey {
    queued: bool,
    timer_pending: TimerPendingKey,
    error_retry_pending: bool,
    last_wait_advance_sig: Option<(u8, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SimStateKey {
    now_bucket: NowBucket,
    fail_on_write_nth: Option<u8>,
    sticky_scrub_fault: Option<StickyScrubFault>,
    drain_on_fence: bool,
    hot_loop_active: bool,
    heal_on_bounce: Option<(ObjectKey, Value)>,
    cluster_mutant: MutantMode,
    sandbox_mutant: MutantMode,
    sandbox_start_settling: bool,
    sandbox_replay_external_status: bool,
    sandbox_default_outcome: Option<ShadowPollStatusKey>,
    cupels: Vec<((String, String), CupelKey)>,
    workloads: Vec<((String, String), WorkloadKey)>,
    objects: Vec<(ObjectKey, Value)>,
    unseedable_namespaces: BTreeSet<String>,
    custom_frames_debug: Option<String>,
    watch_queue: Vec<WatchDeltaKey>,
    sandboxes: Vec<SandboxEntryKey>,
    controller: ControllerStateKey,
    allowed_actions: Vec<UserAction>,
    initial_replicas: i32,
    allow_scale_to_zero_circuit_break: bool,
    max_scrub_ops: usize,
    max_remediation_attempts: u32,
    user_budget: u8,
    restart_budget: u8,
    fault_budget: u8,
    target_bump_budget: u8,
    sibling_budget: u8,
    schedule_ticks_remaining: u8,
    shadow_poll_budget: u8,
    drain_poll_budget: u8,
    sticky_shadow_timeout: bool,
    sticky_drain_stall: bool,
    sticky_rollout_stall: bool,
    sticky_sibling_breaker: bool,
}

fn parse_assay_id(s: &str) -> (String, Option<i64>, Option<u64>) {
    if let Some((before_r, r_tail)) = s.rsplit_once("-r")
        && !r_tail.is_empty()
        && r_tail.bytes().all(|b| b.is_ascii_digit())
        && let Ok(run_seq) = r_tail.parse::<u64>()
    {
        if let Some((prefix, g_tail)) = before_r.rsplit_once("-g")
            && !g_tail.is_empty()
            && g_tail.bytes().all(|b| b.is_ascii_digit())
            && let Ok(generation) = g_tail.parse::<i64>()
        {
            return (prefix.to_string(), Some(generation), Some(run_seq));
        }
        return (before_r.to_string(), None, Some(run_seq));
    }
    (s.to_string(), None, None)
}

fn register_assay_id(s: &str, run_seqs: &mut RankTable<u64>) {
    let (_, _, r) = parse_assay_id(s);
    if let Some(rv) = r {
        run_seqs.insert(rv);
    }
}

fn project_assay_id(s: &str, run_seqs: &RankTable<u64>) -> AssayIdKey {
    let (prefix, g, r) = parse_assay_id(s);
    AssayIdKey {
        prefix,
        gen_exact: g,
        run_seq_rank: run_seqs.rank_opt(r.as_ref()),
    }
}

fn project_object_json(raw: &Value, obj_rvs: &RankTable<RvValue<'_>>) -> Value {
    let mut out = raw.clone();
    if let Some(meta) = out.get_mut("metadata").and_then(Value::as_object_mut)
        && let Some(rv_str) = meta.get("resourceVersion").and_then(Value::as_str)
    {
        let rank = obj_rvs.rank_opt(Some(&RvValue::parse(rv_str)));
        meta.insert(
            "resourceVersion".into(),
            Value::String(format!("rv#{rank}")),
        );
    }
    out
}

fn canonical_workload_annotations(anns: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = anns.clone();
    if let Some(raw) = out.get(FENCE_PLAN_ANNOTATION)
        && let Ok(mut plan) = serde_json::from_str::<PersistedFencePlan>(raw)
    {
        plan.assay_id = plan.assay_id.map(|id| strip_run_seq_suffix(&id));
        plan.fenced_at_secs = None;
        plan.target_generation = None;
        for action in &mut plan.actions {
            match action {
                PersistedScrubAction::DeleteObject { preconditions, .. }
                | PersistedScrubAction::StripStatus { preconditions, .. } => {
                    preconditions.resource_version = None;
                }
            }
        }
        if let Ok(normalized) = serde_json::to_string(&plan) {
            out.insert(FENCE_PLAN_ANNOTATION.into(), normalized);
        }
    }
    out
}

fn effective_workload_gen(w: &TargetWorkloadState) -> i64 {
    let base = w.generation.max(1);
    if w.rollout_pending {
        base.saturating_add(1)
    } else {
        base
    }
}

fn register_cupel_domains<'a>(
    c: &'a Cupel,
    cupel_rvs: &mut RankTable<RvValue<'a>>,
    target_gens: &mut RankTable<i64>,
    run_seqs: &mut RankTable<u64>,
) {
    if let Some(rv) = c.metadata.resource_version.as_deref() {
        cupel_rvs.insert(RvValue::parse(rv));
    }
    if let Some(st) = c.status.as_ref() {
        run_seqs.insert(st.assay_run_counter);
        if let Some(active) = st.active_assay.as_ref() {
            register_assay_id(&active.assay_id, run_seqs);
            run_seqs.insert(active.run_seq);
            register_assay_id(&active.sandbox_namespace, run_seqs);
            target_gens.insert(active.target_generation);
        }
        if let Some(pb) = st.pending_bounce.as_ref() {
            register_assay_id(&pb.assay_id, run_seqs);
            target_gens.insert(pb.target_generation);
        }
        if let Some(tg) = st.observed_managers_target_generation {
            target_gens.insert(tg);
        }
        if let Some(last) = st.last_assay.as_ref() {
            register_assay_id(&last.assay_id, run_seqs);
        }
        if let Some(rem_id) = st.last_remediation_assay_id.as_deref() {
            register_assay_id(rem_id, run_seqs);
        }
    }
}

struct CupelDomains<'a, 'b> {
    cupel_rvs: &'a RankTable<RvValue<'b>>,
    target_gens: &'a RankTable<i64>,
    run_seqs: &'a RankTable<u64>,
}

fn project_cupel_key(
    c: &Cupel,
    ns: &str,
    now: u64,
    workloads: &BTreeMap<(String, String), TargetWorkloadState>,
    domains: &CupelDomains<'_, '_>,
) -> CupelKey {
    let CupelDomains {
        cupel_rvs,
        target_gens,
        run_seqs,
    } = *domains;
    let target_key = (
        c.spec
            .target_ref
            .namespace
            .clone()
            .unwrap_or_else(|| ns.to_string()),
        c.spec.target_ref.name.clone(),
    );
    let status = c.status.as_ref().map(|st| {
        let CupelStatus {
            observed_generation,
            phase,
            assay_run_counter,
            active_assay,
            active_target_lock,
            pending_bounce,
            snapshot_invalidation_count,
            observed_field_managers,
            observed_managers_target_uid,
            observed_managers_target_generation,
            discovery_has_wildcard_rbac,
            discovery_has_unversioned_crd,
            last_assay,
            next_assay_at_secs,
            last_remediation_at_secs,
            rollout_wait_started_at_secs,
            remediation_generation,
            remediation_attempts,
            last_remediation_assay_id,
            last_remediation_outcome,
            conditions,
        } = st;

        let active_assay_key = active_assay.as_ref().map(|a| {
            let ActiveAssayStatus {
                assay_id,
                run_seq,
                sandbox_namespace,
                started_generation,
                target_uid,
                target_generation,
                snapshot_digest,
                confirmed_field_managers,
            } = a;
            ActiveAssayKey {
                assay_id: project_assay_id(assay_id, run_seqs),
                run_seq_rank: run_seqs.rank_opt(Some(run_seq)),
                sandbox_namespace: project_assay_id(sandbox_namespace, run_seqs),
                started_generation: *started_generation,
                target_uid: target_uid.clone(),
                target_generation_rank: target_gens.rank_opt(Some(target_generation)),
                snapshot_digest: snapshot_digest.clone(),
                confirmed_field_managers: confirmed_field_managers.clone(),
            }
        });

        let lock_key = active_target_lock.as_ref().map(|l| {
            let ActiveTargetLock {
                target_namespace,
                target_ref,
                pause_annotation,
            } = l;
            ActiveTargetLockKey {
                target_namespace: target_namespace.clone(),
                target_ref: serde_json::to_value(target_ref).expect("target_ref"),
                pause_annotation: pause_annotation.clone(),
            }
        });

        let bounce_key = pending_bounce.as_ref().map(|pb| {
            let PendingBounceStatus {
                assay_id,
                generation,
                target_uid,
                target_generation,
                attempt_number,
            } = pb;
            PendingBounceKey {
                assay_id: project_assay_id(assay_id, run_seqs),
                generation: *generation,
                target_uid: target_uid.clone(),
                target_generation_rank: target_gens.rank_opt(Some(target_generation)),
                attempt_number: *attempt_number,
            }
        });

        let last_assay_key = last_assay.as_ref().map(|s| {
            let AssaySummary {
                assay_id,
                generation,
                verdict,
                drift_class,
                recommended_action,
                divergences,
                total_divergences,
                truncated_divergences,
                divergence_counts_by_kind,
                message,
            } = s;
            AssaySummaryKey {
                assay_id: project_assay_id(assay_id, run_seqs),
                generation: *generation,
                verdict_json: serde_json::to_value(verdict).expect("verdict"),
                drift_class_json: serde_json::to_value(drift_class).expect("drift_class"),
                recommended_action_json: serde_json::to_value(recommended_action)
                    .expect("recommended_action"),
                divergences_json: serde_json::to_value(divergences).expect("divergences"),
                total_divergences: *total_divergences,
                truncated_divergences: *truncated_divergences,
                divergence_counts_json: serde_json::to_value(divergence_counts_by_kind)
                    .expect("divergence_counts"),
                message: message.clone(),
            }
        });

        let observed_managers_target_gen_bucket = match (
            observed_managers_target_generation,
            workloads.get(&target_key),
        ) {
            (Some(pg), Some(w)) => Some((
                SmallDiffBucket::from_live_and_persisted(w.generation, *pg),
                SmallDiffBucket::from_live_and_persisted(effective_workload_gen(w), *pg),
            )),
            _ => None,
        };

        let condition_keys = conditions
            .iter()
            .map(|cond| {
                let CupelCondition {
                    type_,
                    status,
                    reason,
                    message,
                    observed_generation: cg,
                    last_transition_time,
                } = cond;
                let ltt_secs = u64::try_from(last_transition_time.0.as_second()).unwrap_or(0);
                ConditionKey {
                    type_: type_.clone(),
                    status: status.clone(),
                    reason: reason.clone(),
                    message: message.clone(),
                    observed_generation: *cg,
                    ltt_rel: TimestampRelation::from_stamp_and_now(ltt_secs, now),
                }
            })
            .collect();

        CupelStatusKey {
            observed_generation: *observed_generation,
            phase: *phase as u8,
            assay_run_counter_rank: run_seqs.rank_opt(Some(assay_run_counter)),
            active_assay: active_assay_key,
            active_target_lock: lock_key,
            pending_bounce: bounce_key,
            snapshot_invalidation_count: *snapshot_invalidation_count,
            observed_field_managers: observed_field_managers.clone(),
            observed_managers_target_uid: observed_managers_target_uid.clone(),
            observed_managers_target_generation_rank: target_gens
                .rank_opt(observed_managers_target_generation.as_ref()),
            observed_managers_target_gen_bucket,
            discovery_has_wildcard_rbac: *discovery_has_wildcard_rbac,
            discovery_has_unversioned_crd: *discovery_has_unversioned_crd,
            last_assay: last_assay_key,
            next_assay_rel: next_assay_at_secs
                .map(|d| DeadlineRelation::from_now_and_deadline(now, d)),
            next_assay_eq_now_plus_interval: next_assay_at_secs
                .map(|d| d == now.saturating_add(c.spec.schedule_interval_seconds)),
            last_rem_rel: last_remediation_at_secs
                .map(|ts| TimestampRelation::from_stamp_and_now(ts, now)),
            last_remediation_quiet_rel: last_remediation_at_secs.map(|ts| {
                DeadlineRelation::from_now_and_deadline(
                    now,
                    ts.saturating_add(c.spec.prod_quiet_period_seconds),
                )
            }),
            rollout_wait_rel: rollout_wait_started_at_secs
                .map(|ts| TimestampRelation::from_stamp_and_now(ts, now)),
            rollout_wait_timeout_rel: rollout_wait_started_at_secs.map(|ts| {
                DeadlineRelation::from_now_and_deadline(
                    now,
                    ts.saturating_add(c.spec.max_settle_timeout_seconds.max(1)),
                )
            }),
            remediation_generation: *remediation_generation,
            remediation_attempts: *remediation_attempts,
            last_remediation_assay_id: last_remediation_assay_id
                .as_deref()
                .map(|id| project_assay_id(id, run_seqs)),
            last_remediation_outcome: last_remediation_outcome
                .as_ref()
                .map(|o| serde_json::to_value(o).expect("remediation_outcome")),
            conditions: condition_keys,
        }
    });

    CupelKey {
        name: c.metadata.name.clone(),
        namespace: c.metadata.namespace.clone(),
        uid: c.metadata.uid.clone(),
        generation: c.metadata.generation,
        rv_rank: c
            .metadata
            .resource_version
            .as_deref()
            .map_or(0, |rv| cupel_rvs.rank_opt(Some(&RvValue::parse(rv)))),
        finalizers: c.metadata.finalizers.clone(),
        deletion_timestamp_present: c.metadata.deletion_timestamp.is_some(),
        spec: serde_json::to_value(&c.spec).expect("serialize cupel spec"),
        status,
    }
}

fn project_shadow_poll_status(
    st: &ShadowPollStatus,
    obj_rvs: &RankTable<RvValue<'_>>,
) -> ShadowPollStatusKey {
    match st {
        ShadowPollStatus::Settling { elapsed_secs } => ShadowPollStatusKey::Settling {
            elapsed_secs: *elapsed_secs,
        },
        ShadowPollStatus::TimedOut { elapsed_secs } => ShadowPollStatusKey::TimedOut {
            elapsed_secs: *elapsed_secs,
        },
        ShadowPollStatus::Failed { reason } => ShadowPollStatusKey::Failed {
            reason: reason.clone(),
        },
        ShadowPollStatus::Quiescent(snap) => ShadowPollStatusKey::Quiescent(
            snap.objects
                .iter()
                .map(|(k, o)| (k.clone(), project_object_json(&o.raw, obj_rvs)))
                .collect(),
        ),
    }
}

impl Sim {
    fn state_key_impl(&self) -> Result<SimStateKey, Inconclusive> {
        let Sim {
            cluster,
            sandboxes,
            controller,
            allowed_actions,
            initial_replicas,
            allow_scale_to_zero_circuit_break,
            max_scrub_ops,
            max_remediation_attempts,
            user_budget,
            restart_budget,
            fault_budget,
            target_bump_budget,
            sibling_budget,
            schedule_ticks_remaining,
            shadow_poll_budget,
            drain_poll_budget,
            sticky_shadow_timeout,
            sticky_drain_stall,
            sticky_rollout_stall,
            sticky_sibling_breaker,
        } = self;

        let ModelClusterPort {
            inner:
                InMemoryCluster {
                    cupels,
                    workloads,
                    objects,
                    unseedable_namespaces,
                    custom_frames,
                    watch_queue,
                    rv: _monotonic_cupel_rv_counter,
                    now_secs,
                },
            fail_on_write_nth,
            sticky_scrub_fault,
            drain_on_fence,
            hot_loop_active,
            heal_on_bounce,
            mutant: cluster_mutant,
        } = cluster;

        let ModelSandboxBackend {
            inner:
                InMemorySandboxBackend {
                    entries: sb_entries,
                    default_outcome,
                    simulator: _immutable_simulator,
                    start_settling,
                    replay_external_status,
                    total_provisioned: _total_provisioned_counter,
                },
            mutant: sandbox_mutant,
        } = sandboxes;

        let ControllerState {
            queued,
            timer_pending,
            error_retry_pending,
            last_wait_advance_sig,
        } = controller;

        let now = *now_secs;

        // 1. Collect values into domain-scoped order-preserving RankTables.
        let mut cupel_rvs: RankTable<RvValue<'_>> = RankTable::new();
        let mut obj_rvs: RankTable<RvValue<'_>> = RankTable::new();
        let mut target_gens: RankTable<i64> = RankTable::new();
        let mut run_seqs: RankTable<u64> = RankTable::new();

        for cupel in cupels.values() {
            register_cupel_domains(cupel, &mut cupel_rvs, &mut target_gens, &mut run_seqs);
        }
        for delta in watch_queue {
            if let WatchDelta::Upsert(cupel) = delta {
                register_cupel_domains(cupel, &mut cupel_rvs, &mut target_gens, &mut run_seqs);
            }
        }
        for obj in objects.objects.values() {
            if let Some(rv) = obj.resource_version() {
                obj_rvs.insert(RvValue::parse(rv));
            }
        }
        if let Some((_, obj)) = heal_on_bounce
            && let Some(rv) = obj.resource_version()
        {
            obj_rvs.insert(RvValue::parse(rv));
        }

        let mut parsed_fence_plans: BTreeMap<(String, String), PersistedFencePlan> =
            BTreeMap::new();
        for (wk, w) in workloads {
            target_gens.insert(w.generation);
            if let Some(raw) = w.annotations.get(FENCE_PLAN_ANNOTATION)
                && let Ok(plan) = serde_json::from_str::<PersistedFencePlan>(raw)
            {
                parsed_fence_plans.insert(wk.clone(), plan);
            }
            if let Some(raw) = w.template_annotations.get(RESTARTED_GEN_ANNOTATION) {
                register_assay_id(raw, &mut run_seqs);
            }
        }
        for plan in parsed_fence_plans.values() {
            if let Some(id) = plan.assay_id.as_deref() {
                register_assay_id(id, &mut run_seqs);
            }
            if let Some(tg) = plan.target_generation {
                target_gens.insert(tg);
            }
            for action in &plan.actions {
                let rv_opt = match action {
                    PersistedScrubAction::DeleteObject { preconditions, .. }
                    | PersistedScrubAction::StripStatus { preconditions, .. } => {
                        preconditions.resource_version.as_deref()
                    }
                };
                if let Some(rv) = rv_opt {
                    obj_rvs.insert(RvValue::parse(rv));
                }
            }
        }

        if let Some(ShadowPollStatus::Quiescent(snap)) = default_outcome {
            for obj in snap.objects.values() {
                if let Some(rv) = obj.resource_version() {
                    obj_rvs.insert(RvValue::parse(rv));
                }
            }
        }
        for (map_key, entry) in sb_entries {
            register_assay_id(map_key, &mut run_seqs);
            register_assay_id(&entry.info.assay_id, &mut run_seqs);
            run_seqs.insert(entry.info.run_seq);
            register_assay_id(&entry.info.sandbox_namespace, &mut run_seqs);
            target_gens.insert(entry.info.target_generation);
            for obj in entry.boot_seed.objects.values() {
                if let Some(rv) = obj.resource_version() {
                    obj_rvs.insert(RvValue::parse(rv));
                }
            }
            if let ShadowPollStatus::Quiescent(snap) = &entry.target_status {
                for obj in snap.objects.values() {
                    if let Some(rv) = obj.resource_version() {
                        obj_rvs.insert(RvValue::parse(rv));
                    }
                }
            }
        }

        // 2. Project all state fields using finalized rank tables and bounded time relations.
        let domains = CupelDomains {
            cupel_rvs: &cupel_rvs,
            target_gens: &target_gens,
            run_seqs: &run_seqs,
        };
        let cupel_keys = cupels
            .iter()
            .map(|((ns, name), cupel)| {
                (
                    (ns.clone(), name.clone()),
                    project_cupel_key(cupel, ns, now, workloads, &domains),
                )
            })
            .collect();

        let workload_keys = workloads
            .iter()
            .map(|(wk, w)| {
                let TargetWorkloadState {
                    info,
                    uid,
                    generation,
                    replicas,
                    fence_drain_pending,
                    terminating_replicas,
                    annotations,
                    template_annotations,
                    write_war_active,
                    contested_key,
                    rollout_pending,
                    surge_replicas,
                    unavailable_replicas,
                } = w;
                let mut filtered_anns = annotations.clone();
                let fence_plan = filtered_anns.remove(FENCE_PLAN_ANNOTATION).map(|raw| {
                    if let Some(plan) = parsed_fence_plans.get(wk) {
                        let PersistedFencePlan {
                            assay_id,
                            actions,
                            scrub_completed,
                            generation: pg,
                            fenced_at_secs,
                            target_uid,
                            target_generation,
                        } = plan;
                        FencePlanAnnotationKey::Parsed {
                            assay_id: assay_id
                                .as_deref()
                                .map(|id| project_assay_id(id, &run_seqs)),
                            actions: actions
                                .iter()
                                .map(|a| match a {
                                    PersistedScrubAction::DeleteObject { key, preconditions } => {
                                        ScrubActionKey::DeleteObject {
                                            key: key.clone(),
                                            uid: preconditions.uid.clone(),
                                            rv_rank: preconditions
                                                .resource_version
                                                .as_deref()
                                                .map_or(0, |rv| {
                                                    obj_rvs.rank_opt(Some(&RvValue::parse(rv)))
                                                }),
                                        }
                                    }
                                    PersistedScrubAction::StripStatus {
                                        key,
                                        rules,
                                        preconditions,
                                    } => ScrubActionKey::StripStatus {
                                        key: key.clone(),
                                        rules: serde_json::to_value(rules).expect("rules"),
                                        uid: preconditions.uid.clone(),
                                        rv_rank: preconditions
                                            .resource_version
                                            .as_deref()
                                            .map_or(0, |rv| {
                                                obj_rvs.rank_opt(Some(&RvValue::parse(rv)))
                                            }),
                                    },
                                })
                                .collect(),
                            scrub_completed: *scrub_completed,
                            generation: *pg,
                            fenced_at_rel: fenced_at_secs
                                .map(|ts| TimestampRelation::from_stamp_and_now(ts, now)),
                            fenced_drain_rel: fenced_at_secs.map(|t0| {
                                DeadlineRelation::from_now_and_deadline(
                                    now,
                                    t0.saturating_add(MAX_FENCE_DRAIN_WAIT_SECS),
                                )
                            }),
                            target_uid: target_uid.clone(),
                            target_generation_rank: target_gens
                                .rank_opt(target_generation.as_ref()),
                        }
                    } else {
                        FencePlanAnnotationKey::Raw(raw)
                    }
                });
                let circuit_broken_gen = filtered_anns
                    .get(CIRCUIT_BROKEN_GEN_ANNOTATION)
                    .and_then(|s| s.parse::<i64>().ok())
                    .inspect(|_| {
                        filtered_anns.remove(CIRCUIT_BROKEN_GEN_ANNOTATION);
                    });
                let mut filtered_tpl_anns = template_annotations.clone();
                let restarted_gen_token = filtered_tpl_anns
                    .remove(RESTARTED_GEN_ANNOTATION)
                    .map(|raw| project_assay_id(&raw, &run_seqs));

                (
                    wk.clone(),
                    WorkloadKey {
                        info_debug: format!("{info:?}"),
                        uid: uid.clone(),
                        generation_rank: target_gens.rank_opt(Some(generation)),
                        replicas: *replicas,
                        fence_drain_pending: *fence_drain_pending,
                        terminating_replicas: *terminating_replicas,
                        annotations: filtered_anns,
                        fence_plan,
                        circuit_broken_gen,
                        template_annotations: filtered_tpl_anns,
                        restarted_gen_token,
                        write_war_active: *write_war_active,
                        contested_key: contested_key.clone(),
                        rollout_pending: *rollout_pending,
                        surge_replicas: *surge_replicas,
                        unavailable_replicas: *unavailable_replicas,
                    },
                )
            })
            .collect();

        let object_keys = objects
            .objects
            .iter()
            .map(|(k, obj)| (k.clone(), project_object_json(&obj.raw, &obj_rvs)))
            .collect();

        let watch_keys = watch_queue
            .iter()
            .map(|delta| match delta {
                WatchDelta::Upsert(c) => {
                    let ns = c.metadata.namespace.as_deref().unwrap_or("");
                    WatchDeltaKey::Upsert(Box::new(project_cupel_key(
                        c, ns, now, workloads, &domains,
                    )))
                }
                WatchDelta::Deleted { namespace, name } => WatchDeltaKey::Deleted {
                    namespace: namespace.clone(),
                    name: name.clone(),
                },
            })
            .collect();

        let sandbox_keys = sb_entries
            .iter()
            .map(|(mk, entry)| {
                let InMemorySandboxEntry {
                    info:
                        ActiveSandboxInfo {
                            assay_id,
                            run_seq,
                            sandbox_namespace,
                            cupel_ns,
                            cupel_name,
                            started_generation,
                            target_uid,
                            target_generation,
                            snapshot_digest,
                        },
                    boot_seed,
                    target_status,
                    settling,
                } = entry;
                SandboxEntryKey {
                    map_key: project_assay_id(mk, &run_seqs),
                    assay_id: project_assay_id(assay_id, &run_seqs),
                    run_seq_rank: run_seqs.rank_opt(Some(run_seq)),
                    sandbox_namespace: project_assay_id(sandbox_namespace, &run_seqs),
                    cupel_ns: cupel_ns.clone(),
                    cupel_name: cupel_name.clone(),
                    started_generation: *started_generation,
                    target_uid: target_uid.clone(),
                    target_generation_rank: target_gens.rank_opt(Some(target_generation)),
                    snapshot_digest: snapshot_digest.clone(),
                    boot_seed_objects: boot_seed
                        .objects
                        .iter()
                        .map(|(k, o)| (k.clone(), project_object_json(&o.raw, &obj_rvs)))
                        .collect(),
                    settling: *settling,
                    target_status: project_shadow_poll_status(target_status, &obj_rvs),
                }
            })
            .collect();

        let primary_cupel = cupels.get(&(TEST_NS.into(), TEST_CUPEL.into()));
        let next_assay_ts = primary_cupel
            .and_then(|c| c.status.as_ref())
            .and_then(|s| s.next_assay_at_secs);
        let quiet_due_ts = primary_cupel.and_then(|c| {
            let ts = c.status.as_ref()?.last_remediation_at_secs?;
            Some(ts.saturating_add(c.spec.prod_quiet_period_seconds))
        });
        let rollout_timeout_ts = primary_cupel.and_then(|c| {
            let ts = c.status.as_ref()?.rollout_wait_started_at_secs?;
            Some(ts.saturating_add(c.spec.max_settle_timeout_seconds.max(1)))
        });
        let fence_drain_timeout_ts = parsed_fence_plans
            .values()
            .filter_map(|p| p.fenced_at_secs)
            .max()
            .map(|t0| t0.saturating_add(MAX_FENCE_DRAIN_WAIT_SECS));

        let timer_pending_key = match timer_pending {
            None => TimerPendingKey::None,
            Some(due) if *error_retry_pending => {
                TimerPendingKey::ErrorRetry(DeadlineRelation::from_now_and_deadline(now, *due))
            }
            Some(due) if next_assay_ts == Some(*due) => TimerPendingKey::MatchesNextAssay {
                now_rel: DeadlineRelation::from_now_and_deadline(now, *due),
            },
            Some(due) if quiet_due_ts == Some(*due) => TimerPendingKey::MatchesQuietDue {
                now_rel: DeadlineRelation::from_now_and_deadline(now, *due),
            },
            Some(due) if rollout_timeout_ts == Some(*due) => {
                TimerPendingKey::MatchesRolloutTimeout {
                    now_rel: DeadlineRelation::from_now_and_deadline(now, *due),
                }
            }
            Some(due) if fence_drain_timeout_ts == Some(*due) => {
                TimerPendingKey::MatchesFenceDrainTimeout {
                    now_rel: DeadlineRelation::from_now_and_deadline(now, *due),
                }
            }
            Some(due) => TimerPendingKey::Other(DeadlineRelation::from_now_and_deadline(now, *due)),
        };

        Ok(SimStateKey {
            now_bucket: NowBucket::from_secs(now),
            fail_on_write_nth: *fail_on_write_nth,
            sticky_scrub_fault: *sticky_scrub_fault,
            drain_on_fence: *drain_on_fence,
            hot_loop_active: *hot_loop_active,
            heal_on_bounce: heal_on_bounce
                .as_ref()
                .map(|(k, o)| (k.clone(), project_object_json(&o.raw, &obj_rvs))),
            cluster_mutant: *cluster_mutant,
            sandbox_mutant: *sandbox_mutant,
            sandbox_start_settling: *start_settling,
            sandbox_replay_external_status: *replay_external_status,
            sandbox_default_outcome: default_outcome
                .as_ref()
                .map(|st| project_shadow_poll_status(st, &obj_rvs)),
            cupels: cupel_keys,
            workloads: workload_keys,
            objects: object_keys,
            unseedable_namespaces: unseedable_namespaces.clone(),
            custom_frames_debug: custom_frames.as_ref().map(|f| format!("{f:?}")),
            watch_queue: watch_keys,
            sandboxes: sandbox_keys,
            controller: ControllerStateKey {
                queued: *queued,
                timer_pending: timer_pending_key,
                error_retry_pending: *error_retry_pending,
                last_wait_advance_sig: last_wait_advance_sig
                    .as_ref()
                    .map(|(p, r)| (*p as u8, r.clone())),
            },
            allowed_actions: allowed_actions.clone(),
            initial_replicas: *initial_replicas,
            allow_scale_to_zero_circuit_break: *allow_scale_to_zero_circuit_break,
            max_scrub_ops: *max_scrub_ops,
            max_remediation_attempts: *max_remediation_attempts,
            user_budget: *user_budget,
            restart_budget: *restart_budget,
            fault_budget: *fault_budget,
            target_bump_budget: *target_bump_budget,
            sibling_budget: *sibling_budget,
            schedule_ticks_remaining: *schedule_ticks_remaining,
            shadow_poll_budget: *shadow_poll_budget,
            drain_poll_budget: *drain_poll_budget,
            sticky_shadow_timeout: *sticky_shadow_timeout,
            sticky_drain_stall: *sticky_drain_stall,
            sticky_rollout_stall: *sticky_rollout_stall,
            sticky_sibling_breaker: *sticky_sibling_breaker,
        })
    }

    fn observable(&self) -> String {
        let mut out = String::new();

        for ((ns, name), cupel) in &self.cluster.inner.cupels {
            out.push_str(&format!(
                "cupel {ns}/{name}: {}\n",
                canonical_cupel_json(cupel)
            ));
        }

        for id in self.sandboxes.inner.entries.keys() {
            out.push_str(&format!("sandbox: {}\n", strip_run_seq_suffix(id)));
        }

        for ((ns, name), w) in &self.cluster.inner.workloads {
            out.push_str(&format!(
                "workload {ns}/{name}: replicas={} anns={:?}\n",
                w.replicas,
                canonical_workload_annotations(&w.annotations)
            ));
        }

        for (k, obj) in &self.cluster.inner.objects.objects {
            out.push_str(&format!(
                "object {k}: {}\n",
                canonicalize_value(&obj.raw, false)
            ));
        }

        out
    }

    fn check_resting_invariant(&self) -> Option<String> {
        let cupel_absent = self.cluster.inner.cupels.is_empty();
        let active_sandboxes: Vec<&str> = self
            .sandboxes
            .inner
            .entries
            .keys()
            .map(String::as_str)
            .collect();

        if cupel_absent {
            if !active_sandboxes.is_empty() {
                return Some(format!(
                    "leaked active sandboxes after Cupel deletion: {}",
                    active_sandboxes.join(", ")
                ));
            }
            for ((ns, name), w) in &self.cluster.inner.workloads {
                if self.sticky_sibling_breaker {
                    if w.annotations
                        .get(CIRCUIT_BROKEN_BY_ANNOTATION)
                        .map(String::as_str)
                        != Some(SIBLING_OWNER)
                        || w.annotations
                            .get(CIRCUIT_BROKEN_ANNOTATION)
                            .map(String::as_str)
                            != Some("true")
                    {
                        return Some(format!(
                            "workload {ns}/{name} sibling breaker latch altered after Cupel deletion: anns={:?}",
                            w.annotations
                        ));
                    }
                    continue;
                }
                let has_ctrl_ann = w.annotations.contains_key(FENCED_BY_ANNOTATION)
                    || w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION)
                    || w.annotations.contains_key(FENCE_PLAN_ANNOTATION)
                    || w.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION)
                    || w.annotations.contains_key(CIRCUIT_BROKEN_BY_ANNOTATION)
                    || w.annotations.contains_key(CIRCUIT_BROKEN_GEN_ANNOTATION)
                    || w.annotations.contains_key(DEFAULT_PAUSE_ANNOTATION);
                if w.replicas != self.initial_replicas || has_ctrl_ann {
                    return Some(format!(
                        "workload {ns}/{name} left modified after Cupel deletion: replicas={} (expected {}), anns={:?}",
                        w.replicas, self.initial_replicas, w.annotations
                    ));
                }
            }
            return None;
        }

        let cupel = self
            .cluster
            .inner
            .cupels
            .get(&(TEST_NS.into(), TEST_CUPEL.into()))?;
        if cupel.metadata.deletion_timestamp.is_some() {
            return Some("Cupel stuck terminating with deletionTimestamp at rest".into());
        }
        let phase = cupel.status.as_ref().map(|s| s.phase);
        if matches!(
            phase,
            Some(CupelPhase::RunningShadow | CupelPhase::Remediating)
        ) {
            return Some(format!("Cupel wedged in transient phase {phase:?} at rest"));
        }
        if let Some(pending) = cupel
            .status
            .as_ref()
            .and_then(|s| s.pending_bounce.as_ref())
        {
            return Some(format!(
                "leaked pendingBounce at rest (phase={phase:?}): {pending:?}"
            ));
        }
        if !active_sandboxes.is_empty() {
            return Some(format!(
                "active sandboxes leaked at rest (phase={phase:?}): {}",
                active_sandboxes.join(", ")
            ));
        }
        let custom_pause = cupel.spec.remediation.pause_annotation.as_str();
        if phase != Some(CupelPhase::CircuitBroken) {
            if let Some(lock) = cupel
                .status
                .as_ref()
                .and_then(|s| s.active_target_lock.as_ref())
            {
                return Some(format!(
                    "leaked activeTargetLock outside CircuitBroken (phase={phase:?}): {lock:?}"
                ));
            }
            for ((ns, name), w) in &self.cluster.inner.workloads {
                let has_leaked_ann = w.annotations.contains_key(FENCED_BY_ANNOTATION)
                    || w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION)
                    || w.annotations.contains_key(FENCE_PLAN_ANNOTATION)
                    || w.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION)
                    || w.annotations.contains_key(CIRCUIT_BROKEN_BY_ANNOTATION)
                    || w.annotations.contains_key(CIRCUIT_BROKEN_GEN_ANNOTATION)
                    || w.annotations.contains_key(DEFAULT_PAUSE_ANNOTATION)
                    || w.annotations.contains_key(custom_pause);
                if w.replicas != self.initial_replicas || has_leaked_ann {
                    return Some(format!(
                        "workload {ns}/{name} left fenced/paused or wrong replica count at rest (phase={phase:?}): replicas={}, anns={:?}",
                        w.replicas, w.annotations
                    ));
                }
            }
        } else if self.sticky_sibling_breaker {
            for ((ns, name), w) in &self.cluster.inner.workloads {
                if w.annotations
                    .get(CIRCUIT_BROKEN_BY_ANNOTATION)
                    .map(String::as_str)
                    != Some(SIBLING_OWNER)
                {
                    return Some(format!(
                        "workload {ns}/{name} sibling breaker owner overwritten: anns={:?}",
                        w.annotations
                    ));
                }
            }
            if cupel
                .status
                .as_ref()
                .and_then(|s| s.active_target_lock.as_ref())
                .is_some()
            {
                return Some("non-owning Cupel claimed activeTargetLock on sibling breaker".into());
            }
        }
        None
    }

    fn is_retryable_scrub_abandoned(st: &CupelStatus, spec: &CupelSpec, generation: i64) -> bool {
        spec.mode == AssayMode::Remediate
            && st.phase == CupelPhase::Diverged
            && st.observed_generation == Some(generation)
            && st
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.reason == "ScrubAbandoned")
            && (st.remediation_generation != Some(generation)
                || st.remediation_attempts < spec.remediation.max_remediation_attempts)
    }

    fn is_settled_for_schedule(&self, st: &CupelStatus, spec: &CupelSpec, generation: i64) -> bool {
        if Self::is_retryable_scrub_abandoned(st, spec, generation) {
            return false;
        }
        let has_ready_reason = |reasons: &[&str]| {
            st.conditions
                .iter()
                .any(|c| c.type_ == "Ready" && reasons.contains(&c.reason.as_str()))
        };
        match st.phase {
            CupelPhase::Converged | CupelPhase::Inconclusive => true,
            CupelPhase::Diverged => {
                spec.mode == AssayMode::Audit
                    || st.last_assay.as_ref().is_some_and(|a| {
                        matches!(
                            a.verdict,
                            AssayVerdict::ShadowTimedOut
                                | AssayVerdict::SandboxFailed
                                | AssayVerdict::Inconclusive
                        ) || a.recommended_action == Some(RemediationActionKind::None)
                    })
                    || (st.remediation_generation == Some(generation)
                        && st.remediation_attempts >= spec.remediation.max_remediation_attempts)
                    || has_ready_reason(&[
                        "InvalidSpec",
                        "TargetNotFound",
                        "TargetUnavailable",
                        "PostRemediationTargetUnavailable",
                        "UnauthorizedDiscoveryPolicy",
                        "DiscoveryIncomplete",
                        "MaxScrubOpsExceeded",
                        "ScrubUnauthorizedByTargetRbac",
                        "FencePlanTooLarge",
                        "ScrubAbandoned",
                        "SnapshotInvalidationLimitReached",
                    ])
            }
            CupelPhase::Oscillating => {
                spec.mode == AssayMode::Audit
                    || st
                        .last_assay
                        .as_ref()
                        .is_some_and(|a| a.recommended_action == Some(RemediationActionKind::None))
            }
            CupelPhase::Pending
            | CupelPhase::WaitingProdQuiescent
            | CupelPhase::RunningShadow
            | CupelPhase::Remediating
            | CupelPhase::CircuitBroken => false,
        }
    }

    fn settled_next_assay_deadline(&self) -> Option<u64> {
        let c = self
            .cluster
            .inner
            .cupels
            .get(&(TEST_NS.into(), TEST_CUPEL.into()))?;
        let st = c.status.as_ref()?;
        let deadline = st.next_assay_at_secs?;
        let generation = c.metadata.generation.unwrap_or(1);
        if c.metadata.deletion_timestamp.is_some()
            || c.spec.schedule_interval_seconds == 0
            || st.active_assay.is_some()
            || !self.sandboxes.inner.entries.is_empty()
            || st.observed_generation != Some(generation)
            || !self.is_settled_for_schedule(st, &c.spec, generation)
        {
            return None;
        }
        let has_invalid_spec = st
            .conditions
            .iter()
            .any(|cond| cond.type_ == "Ready" && cond.reason == "InvalidSpec");
        if has_invalid_spec {
            return None;
        }
        if self.cluster.inner.now_secs < deadline && self.controller.timer_pending == Some(deadline)
        {
            Some(deadline)
        } else {
            None
        }
    }

    fn enabled(&self) -> Vec<Step> {
        let mut steps = Vec::new();

        if self.user_budget > 0 {
            let live = self
                .cluster
                .inner
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()));
            for &action in &self.allowed_actions {
                let valid = match action {
                    UserAction::CreateAudit | UserAction::CreateRemediate => live.is_none(),
                    UserAction::SwitchToAudit => live.is_some_and(|c| {
                        c.metadata.deletion_timestamp.is_none()
                            && c.spec.mode == AssayMode::Remediate
                    }),
                    UserAction::SwitchToRemediate => live.is_some_and(|c| {
                        c.metadata.deletion_timestamp.is_none() && c.spec.mode == AssayMode::Audit
                    }),
                    UserAction::InjectInvalidSpec => live.is_some_and(|c| {
                        c.metadata.deletion_timestamp.is_none() && c.validate().is_ok()
                    }),
                    UserAction::RetargetMissingDeployment => live.is_some_and(|c| {
                        c.metadata.deletion_timestamp.is_none()
                            && c.spec.target_ref.name != "missing-controller"
                    }),
                    UserAction::MutateProdGateway => {
                        live.is_some_and(|c| c.metadata.deletion_timestamp.is_none())
                            && self
                                .cluster
                                .inner
                                .objects
                                .get(&ObjectKey::namespaced(
                                    GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
                                    "infra",
                                    "gw",
                                ))
                                .is_some_and(|gw| gw.generation() == Some(1))
                    }
                    UserAction::DeleteCupel => {
                        live.is_some_and(|c| c.metadata.deletion_timestamp.is_none())
                    }
                };
                if valid {
                    steps.push(Step::User(action));
                }
            }
        }

        if self.fault_budget > 0
            && self.cluster.fail_on_write_nth.is_none()
            && (self.controller.queued || !self.cluster.inner.watch_queue.is_empty())
        {
            for nth in 1..=3u8 {
                steps.push(Step::InjectWriteFault(nth));
            }
        }

        if self.restart_budget > 0
            && (!self.cluster.inner.cupels.is_empty()
                || self.controller.queued
                || self.controller.timer_pending.is_some())
        {
            steps.push(Step::ControllerRestart);
        }

        let owner_tag = format!("{TEST_NS}/{TEST_CUPEL}");
        if self.target_bump_budget > 0
            && self.cluster.inner.workloads.values().any(|w| {
                w.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str)
                    == Some(owner_tag.as_str())
                    && w.fence_drain_pending
            })
        {
            steps.push(Step::ExternalTargetBump);
        }

        if self.sibling_budget > 0
            && !self.cluster.inner.cupels.is_empty()
            && self.cluster.inner.workloads.values().any(|w| {
                !w.annotations.contains_key(FENCED_BY_ANNOTATION)
                    && !w.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION)
            })
        {
            steps.push(Step::SiblingAcquireFence);
        }

        if !self.cluster.inner.watch_queue.is_empty() {
            steps.push(Step::WatchCupel);
        }
        if self.controller.queued {
            steps.push(Step::ReconcileCupel);
        }
        let has_settling_sandbox = self.sandboxes.inner.entries.values().any(|e| e.settling);
        if has_settling_sandbox && !self.sticky_shadow_timeout {
            steps.push(Step::SandboxAdvance);
        }
        let has_draining_pods = self.cluster.inner.workloads.values().any(|w| {
            w.replicas == 0
                && (w.fence_drain_pending || w.terminating_replicas.is_some_and(|t| t > 0))
        });
        if has_draining_pods && !self.sticky_drain_stall {
            steps.push(Step::DrainFencedPods);
        }
        let has_rollout_pending = self
            .cluster
            .inner
            .workloads
            .values()
            .any(|w| w.rollout_pending);
        if has_rollout_pending && !self.sticky_rollout_stall {
            steps.push(Step::CompleteRollout);
        }
        let has_sibling_fence = self.cluster.inner.workloads.values().any(|w| {
            w.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str) == Some(SIBLING_OWNER)
        });
        if has_sibling_fence {
            steps.push(Step::SiblingReleaseFence);
        }

        let watch_or_reconcile_ready =
            !self.cluster.inner.watch_queue.is_empty() || self.controller.queued;
        let is_idle_settled = !watch_or_reconcile_ready
            && !has_settling_sandbox
            && !has_draining_pods
            && !has_rollout_pending
            && !has_sibling_fence;
        if is_idle_settled
            && self.schedule_ticks_remaining > 0
            && self.settled_next_assay_deadline().is_some()
        {
            steps.push(Step::TriggerScheduledAssay);
        }

        let timer_allowed = !watch_or_reconcile_ready
            && self.controller.timer_pending.is_some()
            && !has_sibling_fence
            && ((!has_settling_sandbox && !has_draining_pods && !has_rollout_pending)
                || (has_settling_sandbox
                    && (self.shadow_poll_budget > 0 || self.sticky_shadow_timeout))
                || (has_draining_pods && (self.drain_poll_budget > 0 || self.sticky_drain_stall))
                || (has_rollout_pending && self.sticky_rollout_stall));
        if timer_allowed {
            steps.push(Step::TimerRequeue);
        }

        steps
    }

    fn make_cupel_for_sim(&self, mode: AssayMode) -> Cupel {
        let mut c = make_cupel(mode);
        c.spec.remediation.allow_scale_to_zero_circuit_break =
            self.allow_scale_to_zero_circuit_break;
        c.spec.remediation.max_scrub_ops = self.max_scrub_ops;
        c.spec.remediation.max_remediation_attempts = self.max_remediation_attempts;
        c
    }

    fn apply_inner(
        &mut self,
        step: &Step,
        observer: Option<&mut ObservedFlags>,
    ) -> Result<StepOutcome, Inconclusive> {
        let mut outcome = StepOutcome::no_op();
        match step {
            Step::User(action) => {
                self.user_budget -= 1;
                match action {
                    UserAction::CreateAudit => {
                        let c = self.make_cupel_for_sim(AssayMode::Audit);
                        self.cluster.inner.upsert_cupel(c);
                    }
                    UserAction::CreateRemediate => {
                        let c = self.make_cupel_for_sim(AssayMode::Remediate);
                        self.cluster.inner.upsert_cupel(c);
                    }
                    UserAction::SwitchToAudit => {
                        let c = self.make_cupel_for_sim(AssayMode::Audit);
                        self.cluster.inner.upsert_cupel(c);
                    }
                    UserAction::SwitchToRemediate => {
                        let c = self.make_cupel_for_sim(AssayMode::Remediate);
                        self.cluster.inner.upsert_cupel(c);
                    }
                    UserAction::InjectInvalidSpec => {
                        let mut c = self
                            .cluster
                            .inner
                            .cupels
                            .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                            .cloned()
                            .unwrap_or_else(|| self.make_cupel_for_sim(AssayMode::Remediate));
                        c.spec.status_strip[0].slice_path = vec!["status".into()];
                        self.cluster.inner.upsert_cupel(c);
                    }
                    UserAction::RetargetMissingDeployment => {
                        let mut c = self
                            .cluster
                            .inner
                            .cupels
                            .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                            .cloned()
                            .unwrap_or_else(|| self.make_cupel_for_sim(AssayMode::Remediate));
                        c.spec.target_ref.name = "missing-controller".into();
                        self.cluster.inner.upsert_cupel(c);
                    }
                    UserAction::MutateProdGateway => {
                        let gw_key = ObjectKey::namespaced(
                            GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
                            "infra",
                            "gw",
                        );
                        self.cluster.inner.objects.insert(StoredObject::new(
                            gw_key,
                            json!({
                                "apiVersion": "gateway.networking.k8s.io/v1",
                                "kind": "Gateway",
                                "metadata": {
                                    "name": "gw",
                                    "namespace": "infra",
                                    "uid": "gw-uid-1",
                                    "generation": 2,
                                    "resourceVersion": "2"
                                },
                                "spec": {"gatewayClassName": "minkgw-v2"}
                            }),
                        ));
                    }
                    UserAction::DeleteCupel => {
                        self.cluster.inner.request_delete_cupel(TEST_NS, TEST_CUPEL);
                    }
                }
            }
            Step::InjectWriteFault(nth) => {
                self.fault_budget -= 1;
                self.cluster.fail_on_write_nth = Some(*nth);
            }
            Step::ControllerRestart => {
                self.restart_budget -= 1;
                self.controller = ControllerState::default();
                self.cluster.inner.enqueue_initial_list();
            }
            Step::ExternalTargetBump => {
                self.target_bump_budget -= 1;
                let owner_tag = format!("{TEST_NS}/{TEST_CUPEL}");
                for w in self.cluster.inner.workloads.values_mut() {
                    if w.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str)
                        == Some(owner_tag.as_str())
                    {
                        w.generation = w.generation.saturating_add(1);
                    }
                }
            }
            Step::SiblingAcquireFence => {
                self.sibling_budget -= 1;
                for w in self.cluster.inner.workloads.values_mut() {
                    if !w.annotations.contains_key(FENCED_BY_ANNOTATION)
                        && !w.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION)
                    {
                        w.annotations
                            .insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), w.replicas.to_string());
                        w.annotations
                            .insert(FENCED_BY_ANNOTATION.into(), SIBLING_OWNER.into());
                        w.annotations
                            .insert(DEFAULT_PAUSE_ANNOTATION.into(), "true".into());
                        w.replicas = 0;
                        w.generation = w.generation.saturating_add(1);
                    }
                }
            }
            Step::SiblingReleaseFence => {
                for w in self.cluster.inner.workloads.values_mut() {
                    if w.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str)
                        == Some(SIBLING_OWNER)
                    {
                        let restore = w
                            .annotations
                            .remove(PRE_FENCE_REPLICAS_ANNOTATION)
                            .and_then(|s| s.parse::<i32>().ok())
                            .unwrap_or(self.initial_replicas);
                        w.annotations.remove(FENCED_BY_ANNOTATION);
                        w.annotations.remove(DEFAULT_PAUSE_ANNOTATION);
                        w.replicas = restore;
                        w.generation = w.generation.saturating_add(1);
                    }
                }
                self.controller.queued = true;
            }
            Step::TriggerScheduledAssay => {
                if let Some(deadline) = self.settled_next_assay_deadline()
                    && self.schedule_ticks_remaining > 0
                {
                    self.schedule_ticks_remaining -= 1;
                    self.cluster.inner.now_secs = deadline;
                    self.controller.timer_pending = None;
                    self.controller.queued = true;
                }
            }
            Step::WatchCupel => {
                if let Some(delta) = self.cluster.inner.watch_queue.pop_front() {
                    match delta {
                        WatchDelta::Upsert(_) => {
                            self.controller.queued = true;
                        }
                        WatchDelta::Deleted { .. } => {
                            // Matches kube::runtime::Controller: deletion still queues a reconcile
                            // so orphan sandboxes are cleaned up on missing objects.
                            self.controller.queued = true;
                            self.controller.timer_pending = None;
                        }
                    }
                }
            }
            Step::ReconcileCupel => {
                let wait_sig = |inner: &InMemoryCluster| {
                    inner
                        .cupels
                        .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                        .and_then(|c| c.status.as_ref())
                        .map(|st| {
                            let reason = st
                                .conditions
                                .iter()
                                .find(|cond| cond.type_ == "Ready")
                                .map(|cond| cond.reason.clone())
                                .unwrap_or_default();
                            (st.phase, reason)
                        })
                };
                let before_cupels = self.cluster.inner.cupels.clone();
                let before_workloads = self.cluster.inner.workloads.clone();
                let before_objects = self.cluster.inner.objects.clone();
                self.controller.queued = false;
                self.controller.timer_pending = None;
                self.controller.error_retry_pending = false;
                match reconcile_cupel(TEST_NS, TEST_CUPEL, &mut self.cluster, &mut self.sandboxes) {
                    Ok(ReconcileOutcome::AwaitChange) => {
                        self.controller.last_wait_advance_sig = None;
                    }
                    Ok(ReconcileOutcome::RequeueImmediate) => {
                        self.controller.queued = true;
                        self.controller.last_wait_advance_sig = None;
                    }
                    Ok(ReconcileOutcome::RequeueAfterSecs(secs)) => {
                        self.controller.timer_pending =
                            Some(self.cluster.inner.now_secs.saturating_add(secs));
                        let after_sig = wait_sig(&self.cluster.inner);
                        if self.controller.last_wait_advance_sig != after_sig {
                            self.controller.last_wait_advance_sig = None;
                        }
                        // Mutant: simulate a controller that ignores its own status-only
                        // watch event while rewriting `assayRunCounter` on every settled
                        // timer requeue (constant observable, non-quiet resting SCC).
                        if self.cluster.mutant == MutantMode::RewriteStatusAtRest
                            && self.settled_next_assay_deadline().is_some()
                            && let Some(cupel) = self
                                .cluster
                                .inner
                                .cupels
                                .get_mut(&(TEST_NS.into(), TEST_CUPEL.into()))
                            && let Some(st) = cupel.status.as_mut()
                        {
                            st.assay_run_counter = st.assay_run_counter.saturating_add(1);
                        }
                    }
                    Err(_) => {
                        self.controller.timer_pending =
                            Some(self.cluster.inner.now_secs.saturating_add(1));
                        self.controller.error_retry_pending = true;
                        self.controller.last_wait_advance_sig = None;
                    }
                }
                let mutated = self.cluster.inner.cupels != before_cupels
                    || self.cluster.inner.workloads != before_workloads
                    || self.cluster.inner.objects != before_objects;
                if mutated {
                    outcome = StepOutcome::mutated();
                }
            }
            Step::SandboxAdvance => {
                self.sandboxes.inner.advance_all();
                self.controller.queued = true;
            }
            Step::DrainFencedPods => {
                for w in self.cluster.inner.workloads.values_mut() {
                    if w.replicas == 0 {
                        w.fence_drain_pending = false;
                        w.terminating_replicas = None;
                    }
                }
                self.controller.queued = true;
            }
            Step::CompleteRollout => {
                for w in self.cluster.inner.workloads.values_mut() {
                    w.rollout_pending = false;
                }
                self.controller.queued = true;
            }
            Step::TimerRequeue => {
                let due_hint = self.controller.timer_pending.take();
                let is_error_retry = std::mem::take(&mut self.controller.error_retry_pending);
                let has_settling = self.sandboxes.inner.entries.values().any(|e| e.settling);
                let has_draining = self.cluster.inner.workloads.values().any(|w| {
                    w.replicas == 0
                        && (w.fence_drain_pending || w.terminating_replicas.is_some_and(|t| t > 0))
                });
                let has_rollout = self
                    .cluster
                    .inner
                    .workloads
                    .values()
                    .any(|w| w.rollout_pending);
                let current_wait_sig = self
                    .cluster
                    .inner
                    .cupels
                    .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                    .and_then(|c| c.status.as_ref())
                    .map(|st| {
                        let reason = st
                            .conditions
                            .iter()
                            .find(|cond| cond.type_ == "Ready")
                            .map(|cond| cond.reason.clone())
                            .unwrap_or_default();
                        (st.phase, reason)
                    });

                if is_error_retry {
                    if let Some(due) = due_hint
                        && due > self.cluster.inner.now_secs
                    {
                        self.cluster.inner.now_secs = due;
                    }
                } else if has_settling {
                    if self.sticky_shadow_timeout {
                        for entry in self.sandboxes.inner.entries.values_mut() {
                            if entry.settling {
                                entry.settling = false;
                                entry.target_status =
                                    ShadowPollStatus::TimedOut { elapsed_secs: 180 };
                            }
                        }
                    } else if self.shadow_poll_budget > 0 {
                        self.shadow_poll_budget -= 1;
                    }
                } else if has_draining {
                    if self.sticky_drain_stall {
                        let max_fenced_at = self
                            .cluster
                            .inner
                            .workloads
                            .values()
                            .filter_map(|w| w.annotations.get(FENCE_PLAN_ANNOTATION))
                            .filter_map(|raw| serde_json::from_str::<PersistedFencePlan>(raw).ok())
                            .filter_map(|p| p.fenced_at_secs)
                            .max()
                            .unwrap_or(self.cluster.inner.now_secs);
                        let timeout_ts = max_fenced_at.saturating_add(MAX_FENCE_DRAIN_WAIT_SECS);
                        if self.cluster.inner.now_secs < timeout_ts {
                            self.cluster.inner.now_secs = timeout_ts;
                        }
                    } else if self.drain_poll_budget > 0 {
                        self.drain_poll_budget -= 1;
                        self.cluster.inner.now_secs = self.cluster.inner.now_secs.saturating_add(2);
                    }
                } else if has_rollout && self.sticky_rollout_stall {
                    if let Some(c) = self
                        .cluster
                        .inner
                        .cupels
                        .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                    {
                        let wait_started = c
                            .status
                            .as_ref()
                            .and_then(|s| s.rollout_wait_started_at_secs)
                            .unwrap_or(self.cluster.inner.now_secs);
                        let timeout_ts =
                            wait_started.saturating_add(c.spec.max_settle_timeout_seconds.max(1));
                        let target_ts = due_hint.map_or(timeout_ts, |d| d.max(timeout_ts));
                        if self.cluster.inner.now_secs < target_ts
                            && current_wait_sig.as_ref().is_some_and(|(p, r)| {
                                *p == CupelPhase::WaitingProdQuiescent
                                    && (r == "WaitingTargetRollout"
                                        || r == "WaitingPostRemediationRollout")
                            })
                        {
                            self.cluster.inner.now_secs = target_ts;
                        } else if current_wait_sig.is_none()
                            || self.controller.last_wait_advance_sig != current_wait_sig
                        {
                            self.controller.last_wait_advance_sig = current_wait_sig;
                            if let Some(due) = due_hint
                                && due > self.cluster.inner.now_secs
                            {
                                self.cluster.inner.now_secs = due;
                            }
                        }
                    }
                } else if let Some(c) = self
                    .cluster
                    .inner
                    .cupels
                    .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                {
                    if let Some(rem_ts) = c.status.as_ref().and_then(|s| s.last_remediation_at_secs)
                        && c.status
                            .as_ref()
                            .and_then(|s| s.next_assay_at_secs)
                            .is_none_or(|next_deadline| due_hint != Some(next_deadline))
                        && self.cluster.inner.now_secs
                            < rem_ts.saturating_add(c.spec.prod_quiet_period_seconds)
                    {
                        self.cluster.inner.now_secs =
                            rem_ts.saturating_add(c.spec.prod_quiet_period_seconds);
                    } else if let Some(next_deadline) =
                        c.status.as_ref().and_then(|s| s.next_assay_at_secs)
                    {
                        if due_hint == Some(next_deadline) {
                            let is_retryable = c.status.as_ref().is_some_and(|st| {
                                Self::is_retryable_scrub_abandoned(
                                    st,
                                    &c.spec,
                                    c.metadata.generation.unwrap_or(1),
                                )
                            });
                            if is_retryable && next_deadline > self.cluster.inner.now_secs {
                                // Bounded transient retry backoff after ScrubAbandoned when
                                // remediation attempts remain under maxRemediationAttempts.
                                self.cluster.inner.now_secs = next_deadline;
                            }
                            // Otherwise keep `now < next_deadline` for an early pre-deadline
                            // wake-up so `ReconcileCupel` must return `RequeueAfterSecs` with
                            // zero writes. Scheduled deadline advances are modeled via the
                            // budgeted `EdgeKind::User` step `Step::TriggerScheduledAssay`.
                        } else if current_wait_sig.is_none()
                            || self.controller.last_wait_advance_sig != current_wait_sig
                        {
                            self.controller.last_wait_advance_sig = current_wait_sig;
                            if let Some(due) = due_hint
                                && due > self.cluster.inner.now_secs
                            {
                                self.cluster.inner.now_secs = due;
                            }
                        }
                    } else if current_wait_sig.is_none()
                        || self.controller.last_wait_advance_sig != current_wait_sig
                    {
                        let is_waiting_prod_quiet =
                            current_wait_sig.as_ref().is_some_and(|(p, r)| {
                                *p == CupelPhase::WaitingProdQuiescent
                                    && r == "WaitingProdQuiescent"
                            });
                        self.controller.last_wait_advance_sig = current_wait_sig;
                        let target_ts = if is_waiting_prod_quiet {
                            let full_quiet = self
                                .cluster
                                .inner
                                .now_secs
                                .saturating_add(c.spec.prod_quiet_period_seconds);
                            due_hint.map_or(full_quiet, |d| d.max(full_quiet))
                        } else {
                            due_hint.unwrap_or(self.cluster.inner.now_secs)
                        };
                        if target_ts > self.cluster.inner.now_secs {
                            self.cluster.inner.now_secs = target_ts;
                        }
                    }
                } else if let Some(due) = due_hint
                    && due > self.cluster.inner.now_secs
                {
                    self.cluster.inner.now_secs = due;
                }
                self.controller.queued = true;
            }
        }
        if let Some(obs) = observer {
            obs.record(self);
        }
        Ok(outcome)
    }

    fn prepare_clean_start(&self) -> Sim {
        let mut fresh = self.clone();
        fresh.user_budget = 0;
        fresh.restart_budget = 0;
        fresh.fault_budget = 0;
        fresh.target_bump_budget = 0;
        fresh.sibling_budget = 0;
        fresh.schedule_ticks_remaining = 0;
        fresh.shadow_poll_budget = 0;
        fresh.drain_poll_budget = 0;
        fresh.cluster.fail_on_write_nth = None;
        fresh.cluster.heal_on_bounce = None;
        fresh.cluster.mutant = MutantMode::None;
        fresh.sandboxes.mutant = MutantMode::None;
        fresh.sandboxes.inner.entries.clear();
        fresh.sandboxes.inner.total_provisioned = 0;
        fresh.sandboxes.inner.start_settling = fresh.sticky_shadow_timeout;
        fresh.controller = ControllerState::default();

        let custom_pauses: Vec<String> = fresh
            .cluster
            .inner
            .cupels
            .values()
            .map(|c| c.spec.remediation.pause_annotation.clone())
            .collect();
        for cupel in fresh.cluster.inner.cupels.values_mut() {
            cupel.status = None;
        }
        for w in fresh.cluster.inner.workloads.values_mut() {
            w.annotations.remove(FENCED_BY_ANNOTATION);
            w.annotations.remove(PRE_FENCE_REPLICAS_ANNOTATION);
            w.annotations.remove(FENCE_PLAN_ANNOTATION);
            w.annotations.remove(DEFAULT_PAUSE_ANNOTATION);
            for pause in &custom_pauses {
                w.annotations.remove(pause);
            }
            if fresh.sticky_sibling_breaker {
                w.annotations
                    .insert(CIRCUIT_BROKEN_ANNOTATION.into(), "true".into());
                w.annotations
                    .insert(CIRCUIT_BROKEN_BY_ANNOTATION.into(), SIBLING_OWNER.into());
                w.annotations
                    .insert(CIRCUIT_BROKEN_GEN_ANNOTATION.into(), "1".into());
                w.replicas = 0;
            } else {
                w.annotations.remove(CIRCUIT_BROKEN_ANNOTATION);
                w.annotations.remove(CIRCUIT_BROKEN_BY_ANNOTATION);
                w.annotations.remove(CIRCUIT_BROKEN_GEN_ANNOTATION);
                w.replicas = fresh.initial_replicas;
            }
            w.fence_drain_pending = false;
            w.terminating_replicas = None;
            w.rollout_pending = fresh.sticky_rollout_stall;
            w.surge_replicas = 0;
        }
        fresh.cluster.inner.enqueue_initial_list();
        fresh
    }
}

#[derive(Clone, Debug, Default)]
struct ObservedFlags {
    ready_reasons: BTreeSet<String>,
    snapshot_invalidated: bool,
    ran_second_assay: bool,
    saw_shadow_timed_out: bool,
    saw_pending_bounce: bool,
    healed_keys_when_converged: BTreeSet<ObjectKey>,
    circuit_broken_replicas: BTreeSet<i32>,
}

impl ObservedFlags {
    fn has_ready_reason(&self, reason: &str) -> bool {
        self.ready_reasons.contains(reason)
    }

    fn record(&mut self, sim: &Sim) {
        if let Some(cupel) = sim
            .cluster
            .inner
            .cupels
            .get(&(TEST_NS.into(), TEST_CUPEL.into()))
            && let Some(st) = cupel.status.as_ref()
        {
            for cond in &st.conditions {
                if cond.type_ == "Ready" {
                    self.ready_reasons.insert(cond.reason.clone());
                }
                if cond.type_ == "SnapshotChanged" && cond.reason == "SnapshotInvalidated" {
                    self.snapshot_invalidated = true;
                }
            }
            if st.phase == CupelPhase::Converged && st.assay_run_counter >= 2 {
                self.ran_second_assay = true;
            }
            if st
                .last_assay
                .as_ref()
                .is_some_and(|a| a.verdict == cupeler_types::AssayVerdict::ShadowTimedOut)
            {
                self.saw_shadow_timed_out = true;
            }
            if st.pending_bounce.is_some() {
                self.saw_pending_bounce = true;
            }
            if st.phase == CupelPhase::Converged {
                for key in sim.cluster.inner.objects.objects.keys() {
                    self.healed_keys_when_converged.insert(key.clone());
                }
            }
            if st.phase == CupelPhase::CircuitBroken
                && let Some(w) = sim
                    .cluster
                    .inner
                    .workloads
                    .get(&(TEST_NS.into(), TEST_TARGET.into()))
            {
                self.circuit_broken_replicas.insert(w.replicas);
            }
        }
    }
}

impl EsrModel for Sim {
    type Context = ();
    type Step = Step;
    type StateKey = SimStateKey;
    type Observable = String;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        self.state_key_impl()
    }

    fn observable(&self) -> Self::Observable {
        self.observable()
    }

    fn enabled(&self) -> Vec<Self::Step> {
        self.enabled()
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        step.edge_kind()
    }

    fn apply(
        &mut self,
        _ctx: &mut Self::Context,
        step: &Self::Step,
    ) -> Result<StepOutcome, Inconclusive> {
        self.apply_inner(step, None)
    }

    fn prepare_clean_start(&self) -> Self {
        self.prepare_clean_start()
    }

    fn check_resting_invariant(&self) -> Option<String> {
        self.check_resting_invariant()
    }
}

#[derive(Clone)]
struct ObservedSim {
    sim: Sim,
    in_oracle: bool,
}

impl EsrModel for ObservedSim {
    type Context = ObservedFlags;
    type Step = Step;
    type StateKey = SimStateKey;
    type Observable = String;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        self.sim.state_key_impl()
    }

    fn observable(&self) -> Self::Observable {
        self.sim.observable()
    }

    fn enabled(&self) -> Vec<Self::Step> {
        self.sim.enabled()
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        step.edge_kind()
    }

    fn apply(
        &mut self,
        ctx: &mut Self::Context,
        step: &Self::Step,
    ) -> Result<StepOutcome, Inconclusive> {
        let obs = (!self.in_oracle).then_some(ctx);
        self.sim.apply_inner(step, obs)
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            sim: self.sim.prepare_clean_start(),
            in_oracle: true,
        }
    }

    fn check_resting_invariant(&self) -> Option<String> {
        self.sim.check_resting_invariant()
    }
}

fn make_cupel(mode: AssayMode) -> Cupel {
    Cupel {
        metadata: ObjectMeta {
            name: Some(TEST_CUPEL.into()),
            namespace: Some(TEST_NS.into()),
            ..Default::default()
        },
        spec: CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: TEST_TARGET.into(),
                namespace: None,
            },
            mode,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: Default::default(),
            status_strip: vec![StatusStripRule::shared_slice_by_field(
                GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
                vec!["status".into(), "parents".into()],
                "controllerName",
                "minkgw.io/gw",
            )],
            replay_external_status: Default::default(),
            pod_overrides: Default::default(),
            sandbox: Default::default(),
            diff: DiffPolicy::default(),
            remediation: Default::default(),
        },
        status: None,
    }
}

fn base_cluster(write_war_active: bool) -> ModelClusterPort {
    base_cluster_with(write_war_active, 1)
}

fn base_cluster_with(write_war_active: bool, initial_replicas: i32) -> ModelClusterPort {
    let mut cluster = InMemoryCluster::default();
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");

    cluster.workloads.insert(
        (TEST_NS.into(), TEST_TARGET.into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: TEST_TARGET.into(),
                namespace: TEST_NS.into(),
                service_account: "minkgw-sa".into(),
                container_name: "controller".into(),
                image: "ghcr.io/minkgw/controller:v0.7.0".into(),
                args: vec!["--leader-elect=true".into()],
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["gateway.networking.k8s.io".into()],
                        resources: vec!["gateways".into(), "tcproutes".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..RbacRule::default()
                    },
                    RbacRule {
                        api_groups: vec!["gateway.networking.k8s.io".into()],
                        resources: vec!["tcproutes/status".into()],
                        verbs: vec!["patch".into()],
                        ..RbacRule::default()
                    },
                    RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["services".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "delete".into(),
                        ],
                        ..RbacRule::default()
                    },
                    RbacRule {
                        api_groups: vec!["discovery.k8s.io".into()],
                        resources: vec!["endpointslices".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..RbacRule::default()
                    },
                ],
                served_versions: BTreeMap::from([
                    (
                        ("gateway.networking.k8s.io".into(), "gateways".into()),
                        "v1".into(),
                    ),
                    (
                        ("gateway.networking.k8s.io".into(), "tcproutes".into()),
                        "v1".into(),
                    ),
                    (
                        ("discovery.k8s.io".into(), "endpointslices".into()),
                        "v1".into(),
                    ),
                ]),
                ..Default::default()
            },
            uid: "deploy-uid-1".into(),
            generation: 1,
            replicas: initial_replicas,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active,
            contested_key: write_war_active.then_some(route_key),
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    ModelClusterPort {
        inner: cluster,
        fail_on_write_nth: None,
        sticky_scrub_fault: None,
        drain_on_fence: false,
        hot_loop_active: false,
        heal_on_bounce: None,
        mutant: MutantMode::None,
    }
}

fn explore_with_flags(initial: Sim, max_states: usize) -> (EsrReport, ObservedFlags) {
    let mut flags = ObservedFlags::default();
    flags.record(&initial);
    let report = explore_model_with_context(
        ObservedSim {
            sim: initial,
            in_oracle: false,
        },
        &mut flags,
        ExploreConfig {
            max_states,
            ..ExploreConfig::default()
        },
    );
    (report, flags)
}

fn explore(initial: Sim, max_states: usize) -> EsrReport {
    explore_model(
        initial,
        ExploreConfig {
            max_states,
            ..ExploreConfig::default()
        },
    )
}

fn assert_converges(report: &EsrReport, context: &str) {
    assert!(
        report.is_converged(),
        "{context}: expected Converged, got {:?} (states={}, edges={}, resting={})",
        report.outcome,
        report.states,
        report.edges,
        report.resting_components
    );
}

fn report_violations(report: &EsrReport) -> &[EsrViolation] {
    match &report.outcome {
        EsrOutcome::Violations(vs) => vs.as_slice(),
        other => panic!("expected EsrOutcome::Violations, got {other:?}"),
    }
}

#[test]
fn esr_clean_target_converges() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");
    let eps_gvr = GvrSelector::new("discovery.k8s.io", "v1", "endpointslices");

    let mut cluster = base_cluster(false);
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1},
            "spec": {"gatewayClassName": "minkgw"}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
            "status": {"parents": [{
                "controllerName": "minkgw.io/gw",
                "parentRef": {"name": "gw", "namespace": "infra"},
                "conditions": [{"type": "Accepted", "status": "True"}]
            }]}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "gw-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "namespace": "infra",
                "uid": "svc-uid-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
        }),
    ));
    // Built-in controller child (EndpointSlice owned by Service) must stay intact and never trigger drift.
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(eps_gvr, "infra", "gw-svc-abc"),
        json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "gw-svc-abc",
                "namespace": "infra",
                "uid": "eps-uid-1",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "Service",
                    "name": "gw-svc",
                    "uid": "svc-uid-1",
                    "controller": true
                }],
                "managedFields": [{
                    "manager": "endpointslice-controller",
                    "operation": "Apply",
                    "fieldsV1": {"f:endpoints": {}}
                }]
            },
            "addressType": "IPv4",
            "endpoints": [{"addresses": ["10.0.0.5"]}]
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::new(true),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::CreateRemediate,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 1,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(&report, "ESR violations");
    assert!(report.resting_components >= 1);
}

#[test]
fn esr_diverged_target_fence_scrub_restart_converges() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    // Diverged world: Gateway was deleted, yet prod kept leftover TCPRoute
    // status and an orphaned Service owned by the deleted Gateway.
    let mut cluster = base_cluster(false);
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
            "status": {"parents": [{
                "controllerName": "minkgw.io/gw",
                "parentRef": {"name": "gw", "namespace": "infra"},
                "conditions": [{"type": "Accepted", "status": "True"}]
            }]}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "leaked"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "deleted-gw-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::new(false),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::SwitchToRemediate,
                UserAction::CreateRemediate,
            ],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(&report, "ESR violations");
}

#[test]
fn esr_oscillating_target_circuit_breaks_and_cleans_up_on_delete() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let mut cluster = base_cluster(true);
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        10_000,
    );
    assert_converges(&report, "ESR violations");
}

#[test]
fn esr_delete_cupel_mid_assay_leaves_zero_sandboxes() {
    let cluster = base_cluster(false);
    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::new(true),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 1,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        10_000,
    );
    assert_converges(&report, "ESR violations");
}

#[test]
fn esr_mutation_leaked_sandbox_detected() {
    let cluster = base_cluster(false);
    let mut sandboxes = ModelSandboxBackend::new(true);
    sandboxes.mutant = MutantMode::SkipSandboxTeardown;
    let report = explore(
        Sim {
            cluster,
            sandboxes,
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 0,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        10_000,
    );
    assert!(
        report_violations(&report).iter().any(|v| matches!(
            v,
            EsrViolation::InvariantViolation { detail, .. } if detail.contains("leaked active sandboxes")
        )),
        "expected InvariantViolation naming leaked sandbox, got: {:#?}",
        report.outcome
    );
}

#[test]
fn esr_mutation_ephemeral_memory_detected() {
    let svc_gvr = GvrSelector::core("v1", "services");
    let mut cluster = base_cluster(false);
    cluster.mutant = MutantMode::DropDurableFenceOwner;
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "leaked"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 1,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        10_000,
    );
    assert!(
        report_violations(&report).iter().any(|v| matches!(
            v,
            EsrViolation::InvariantViolation { detail, .. } if detail.contains("left fenced/paused or wrong replica count")
        )),
        "expected InvariantViolation naming stuck fenced workload, got: {:#?}",
        report.outcome
    );
}

#[test]
fn esr_generalized_port_fault_and_non_unit_replicas_converges() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    for initial_replicas in [3, 0] {
        let mut cluster = base_cluster_with(false, initial_replicas);
        cluster.inner.objects.insert(StoredObject::new(
            ObjectKey::namespaced(route_gvr.clone(), "apps", "r"),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
                "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
                "status": {"parents": [{
                    "controllerName": "minkgw.io/gw",
                    "parentRef": {"name": "gw", "namespace": "infra"},
                    "conditions": [{"type": "Accepted", "status": "True"}]
                }]}
            }),
        ));
        cluster.inner.objects.insert(StoredObject::new(
            ObjectKey::namespaced(svc_gvr.clone(), "infra", "leaked"),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leaked",
                    "namespace": "infra",
                    "uid": "svc-leaked-1",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "name": "gw",
                        "uid": "deleted-gw-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let report = explore(
            Sim {
                cluster,
                sandboxes: ModelSandboxBackend::default(),
                controller: ControllerState::default(),
                allowed_actions: vec![UserAction::CreateRemediate, UserAction::DeleteCupel],
                initial_replicas,
                allow_scale_to_zero_circuit_break: true,
                max_scrub_ops: 10,
                max_remediation_attempts: 1,
                user_budget: 2,
                restart_budget: 1,
                fault_budget: 1,
                target_bump_budget: 0,
                sibling_budget: 0,
                schedule_ticks_remaining: 0,
                shadow_poll_budget: 0,
                drain_poll_budget: 0,
                sticky_shadow_timeout: false,
                sticky_drain_stall: false,
                sticky_rollout_stall: false,
                sticky_sibling_breaker: false,
            },
            30_000,
        );
        assert_converges(
            &report,
            &format!("ESR violations for initial_replicas={initial_replicas}"),
        );
    }
}

#[test]
fn esr_persistent_spec_mismatch_terminates_and_converges() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    // Prod carries Gateway + Service with spec.type=LoadBalancer, while
    // simulate_shadow produces Service with spec.type=ClusterIP -> persistent
    // SpecMismatch that max_remediation_attempts must bound cleanly even under
    // multi-write fault injection across unfence + receipt status writes.
    let mut cluster = base_cluster(false);
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1},
            "spec": {"gatewayClassName": "minkgw"}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
            "status": {"parents": [{
                "controllerName": "minkgw.io/gw",
                "parentRef": {"name": "gw", "namespace": "infra"},
                "conditions": [{"type": "Accepted", "status": "True"}]
            }]}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "gw-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "namespace": "infra",
                "uid": "svc-uid-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }]
            },
            "spec": {"type": "LoadBalancer", "ports": [{"port": 9000}]}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 1,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        25_000,
    );
    assert_converges(&report, "ESR violations");
}

#[test]
fn esr_periodic_timer_reassay_converges() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    let mut cluster = base_cluster(false);
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1},
            "spec": {"gatewayClassName": "minkgw"}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
            "status": {"parents": [{
                "controllerName": "minkgw.io/gw",
                "parentRef": {"name": "gw", "namespace": "infra"},
                "conditions": [{"type": "Accepted", "status": "True"}]
            }]}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "gw-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "namespace": "infra",
                "uid": "svc-uid-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
        }),
    ));

    // Budgeted Step::TriggerScheduledAssay (EdgeKind::User) advances to the 300s
    // scheduled deadline to run a second periodic assay, while Step::TimerRequeue
    // verifies early pre-deadline wake-ups perform zero writes and settle quietly.
    let (report, states) = explore_with_flags(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 1,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(&report, "ESR violations");
    assert!(
        states.ran_second_assay,
        "expected budgeted TriggerScheduledAssay to reach scheduled deadline and complete a 2nd assay"
    );
}

#[test]
fn esr_sticky_scrub_faults_invalid_spec_and_retarget_never_strand_workload() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    // Part A: Sticky Forbidden / Conflict scrub faults + InvalidSpec + Retarget + Delete on 3-replica target.
    for sticky in [StickyScrubFault::Forbidden, StickyScrubFault::Conflict] {
        let mut cluster = base_cluster_with(false, 3);
        cluster.sticky_scrub_fault = Some(sticky);
        cluster.inner.objects.insert(StoredObject::new(
            ObjectKey::namespaced(route_gvr.clone(), "apps", "r"),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
                "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
                "status": {"parents": [{
                    "controllerName": "minkgw.io/gw",
                    "parentRef": {"name": "gw", "namespace": "infra"},
                    "conditions": [{"type": "Accepted", "status": "True"}]
                }]}
            }),
        ));
        cluster.inner.objects.insert(StoredObject::new(
            ObjectKey::namespaced(svc_gvr.clone(), "infra", "leaked"),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leaked",
                    "namespace": "infra",
                    "uid": "svc-leaked-1",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "name": "gw",
                        "uid": "deleted-gw-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let report = explore(
            Sim {
                cluster,
                sandboxes: ModelSandboxBackend::default(),
                controller: ControllerState::default(),
                allowed_actions: vec![
                    UserAction::CreateRemediate,
                    UserAction::InjectInvalidSpec,
                    UserAction::RetargetMissingDeployment,
                    UserAction::DeleteCupel,
                ],
                initial_replicas: 3,
                allow_scale_to_zero_circuit_break: true,
                max_scrub_ops: 10,
                max_remediation_attempts: 1,
                user_budget: 2,
                restart_budget: 1,
                fault_budget: 0,
                target_bump_budget: 0,
                sibling_budget: 0,
                schedule_ticks_remaining: 0,
                shadow_poll_budget: 0,
                drain_poll_budget: 0,
                sticky_shadow_timeout: false,
                sticky_drain_stall: false,
                sticky_rollout_stall: false,
                sticky_sibling_breaker: false,
            },
            20_000,
        );
        assert_converges(&report, &format!("ESR violations for sticky={sticky:?}"));
    }

    // Part B: Write-war CircuitBroken + InvalidSpec + Retarget + Delete on 3-replica target.
    let mut war_cluster = base_cluster_with(true, 3);
    war_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    let war_report = explore(
        Sim {
            cluster: war_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateRemediate,
                UserAction::InjectInvalidSpec,
                UserAction::RetargetMissingDeployment,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 3,
            restart_budget: 1,
            fault_budget: 1,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        35_000,
    );
    assert_converges(
        &war_report,
        "ESR violations for circuit-broken retarget/invalid",
    );
}

#[test]
fn esr_mode_switch_during_fence_drain_cancels_scrub_and_converges() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    let mut cluster = base_cluster_with(false, 3);
    cluster.drain_on_fence = true;
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "leaked"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-drain-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "deleted-gw-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateRemediate,
                UserAction::SwitchToAudit,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 1,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        20_000,
    );
    assert_converges(&report, "ESR violations during mid-drain mode switch");
}

#[test]
fn esr_shadow_timeout_drain_timeout_and_manager_refinement_converge() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    // Part A: ShadowTimedOut via settling timer requeue tears down sandbox and converges.
    let mut timeout_cluster = base_cluster(false);
    timeout_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr.clone(), "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1}
        }),
    ));
    let (to_report, to_states) = explore_with_flags(
        Sim {
            cluster: timeout_cluster,
            sandboxes: ModelSandboxBackend::new(true),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: true,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        10_000,
    );
    assert_converges(&to_report, "ESR violations for ShadowTimedOut");
    assert!(
        to_states.saw_shadow_timed_out,
        "expected ESR exploration to reach ShadowTimedOut"
    );

    // Part B: MAX_FENCE_DRAIN_WAIT_SECS drain timeout via TimerRequeue aborts scrub and restores 3 replicas.
    let mut drain_cluster = base_cluster_with(false, 3);
    drain_cluster.drain_on_fence = true;
    drain_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr.clone(), "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    drain_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr.clone(), "infra", "leaked"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-stall-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "deleted-gw-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let (drain_report, drain_states) = explore_with_flags(
        Sim {
            cluster: drain_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate, UserAction::DeleteCupel],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: true,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(
        &drain_report,
        "ESR violations for MAX_FENCE_DRAIN_WAIT_SECS timeout",
    );
    assert!(
        drain_states.has_ready_reason("ScrubAbandoned"),
        "expected ESR exploration to reach ScrubAbandoned on drain timeout"
    );

    // Part C: RefiningFieldManagers (learning generic Kubebuilder "manager" across Pass 1 -> Pass 2).
    let mut refine_cluster = base_cluster(false);
    refine_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1}
        }),
    ));
    // Helm-managed Service owned by Gateway: Pass 1 strips it (no confirmed manager yet);
    // once Pass 1 confirms "manager" from shadow's gw-svc, Pass 2 preserves helm-svc as input!
    refine_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr.clone(), "infra", "helm-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "helm-svc",
                "namespace": "infra",
                "uid": "helm-svc-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }],
                "managedFields": [{"manager": "helm", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 8080}]}
        }),
    ));
    refine_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr.clone(), "infra", "gw-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "namespace": "infra",
                "uid": "gw-svc-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
        }),
    ));
    let refine_sb = ModelSandboxBackend::with_simulator(true, move |req| {
        let mut out = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        let gw_key = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
            "infra",
            "gw",
        );
        if let Some(gw) = req.seed.objects.get(&gw_key) {
            let gw_uid = gw.uid().unwrap_or("gw-uid-1");
            out.insert(StoredObject::new(
                ObjectKey::namespaced(svc_gvr.clone(), "infra", "gw-svc"),
                json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": "gw-svc",
                        "namespace": "infra",
                        "ownerReferences": [{
                            "apiVersion": "gateway.networking.k8s.io/v1",
                            "kind": "Gateway",
                            "name": "gw",
                            "uid": gw_uid,
                            "controller": true
                        }],
                        "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                    },
                    "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
                }),
            ));
        }
        ShadowPollStatus::Quiescent(out)
    });
    let (refine_report, refine_states) = explore_with_flags(
        Sim {
            cluster: refine_cluster,
            sandboxes: refine_sb,
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 1,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 1,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        25_000,
    );
    assert_converges(&refine_report, "ESR violations for RefiningFieldManagers");
    assert!(
        refine_states.has_ready_reason("RefiningFieldManagers"),
        "expected ESR exploration to traverse RefiningFieldManagers"
    );
}

#[test]
fn esr_missed_event_bounce_with_faults_converges() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let svc_gvr = GvrSelector::core("v1", "services");

    // Missed-event drift: prod has Gateway `infra/gw` but is missing child Service
    // `infra/gw-svc` that the clean-start shadow creates (`UnexpectedInShadow` ->
    // `InMemoryOrMissedEventDrift` -> `BounceTargetPods`). Once the target pods
    // are bounced, the restarted operator creates `gw-svc` and verification converges.
    let mut cluster = base_cluster(false);
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1},
            "spec": {"gatewayClassName": "minkgw"}
        }),
    ));
    let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");
    cluster.heal_on_bounce = Some((
        svc_key.clone(),
        StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "gw-svc",
                    "namespace": "infra",
                    "uid": "svc-uid-healed",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "name": "gw",
                        "uid": "gw-uid-1",
                        "controller": true
                    }],
                    "managedFields": [{
                        "manager": TEST_TARGET,
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:spec": {"f:type": {}, "f:ports": {}}}
                    }]
                },
                "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
            }),
        ),
    ));

    let (report, states) = explore_with_flags(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateRemediate,
                UserAction::SwitchToAudit,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 1,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        30_000,
    );
    assert_converges(&report, "ESR violations for BounceTargetPods with faults");
    assert!(
        states.saw_pending_bounce,
        "expected ESR exploration to traverse write-ahead pendingBounce"
    );
    assert!(
        states.healed_keys_when_converged.contains(&svc_key),
        "expected BounceTargetPods remediation to heal missing child and converge"
    );
}

fn states_have_ready_reason(flags: &ObservedFlags, reason: &str) -> bool {
    flags.has_ready_reason(reason)
}

fn insert_clean_gw_world(cluster: &mut ModelClusterPort) {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1, "resourceVersion": "1"},
            "spec": {"gatewayClassName": "minkgw"}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
            "status": {"parents": [{
                "controllerName": "minkgw.io/gw",
                "parentRef": {"name": "gw", "namespace": "infra"},
                "conditions": [{"type": "Accepted", "status": "True"}]
            }]}
        }),
    ));
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "gw-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "namespace": "infra",
                "uid": "svc-uid-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
        }),
    ));
}

fn insert_diverged_orphan_world(cluster: &mut ModelClusterPort, orphan_count: usize) {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");
    cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
            "status": {"parents": [{
                "controllerName": "minkgw.io/gw",
                "parentRef": {"name": "gw", "namespace": "infra"},
                "conditions": [{"type": "Accepted", "status": "True"}]
            }]}
        }),
    ));
    for i in 0..orphan_count {
        let name = if i == 0 {
            "leaked".to_string()
        } else {
            format!("leaked-{i}")
        };
        cluster.inner.objects.insert(StoredObject::new(
            ObjectKey::namespaced(svc_gvr.clone(), "infra", &name),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": name,
                    "namespace": "infra",
                    "uid": format!("svc-leaked-{i}"),
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "name": "gw",
                        "uid": "deleted-gw-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
    }
}

#[test]
fn esr_oscillation_audit_rearm_pause_only_and_hot_loop_converge() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");

    // Part A: Write-war Audit -> Remediate -> SwitchToAudit re-arms breaker cleanly.
    let mut war_cluster = base_cluster_with(true, 3);
    war_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr.clone(), "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    let (a_report, a_states) = explore_with_flags(
        Sim {
            cluster: war_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::CreateRemediate,
                UserAction::SwitchToAudit,
                UserAction::SwitchToRemediate,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        20_000,
    );
    assert_converges(&a_report, "ESR violations for write-war audit/rearm");
    assert!(
        states_have_ready_reason(&a_states, "Oscillating"),
        "expected Audit write war to traverse Oscillating"
    );
    assert!(
        states_have_ready_reason(&a_states, "CircuitBreakerRearmed"),
        "expected SwitchToAudit from CircuitBroken to traverse CircuitBreakerRearmed"
    );

    // Part B: Pause-only breaker (allow_scale_to_zero_circuit_break = false) leaves replicas == 3.
    let mut pause_cluster = base_cluster_with(true, 3);
    pause_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr.clone(), "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    let (b_report, b_states) = explore_with_flags(
        Sim {
            cluster: pause_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateRemediate,
                UserAction::SwitchToAudit,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: false,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(&b_report, "ESR violations for pause-only breaker");
    assert!(
        b_states.circuit_broken_replicas.contains(&3),
        "expected pause-only CircuitBroken to retain 3 replicas"
    );

    // Part C: SingleControllerHotLoop reports Oscillating with None action and never scales to 0.
    let mut hot_cluster = base_cluster_with(false, 3);
    hot_cluster.hot_loop_active = true;
    hot_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    let (c_report, c_states) = explore_with_flags(
        Sim {
            cluster: hot_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::CreateRemediate,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(&c_report, "ESR violations for SingleControllerHotLoop");
    assert!(
        states_have_ready_reason(&c_states, "SingleControllerHotLoop"),
        "expected SingleControllerHotLoop exploration"
    );
}

#[test]
fn esr_interrupted_abort_on_drain_timeout_and_scrub_fault_converges() {
    // Part A: Interrupted drain-timeout abort with write faults exercises AbortingScrub,
    // already_aborted retry, and finish_interrupted_abort.
    let mut abort_cluster = base_cluster_with(false, 3);
    abort_cluster.drain_on_fence = true;
    insert_diverged_orphan_world(&mut abort_cluster, 1);
    let (a_report, a_states) = explore_with_flags(
        Sim {
            cluster: abort_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate, UserAction::DeleteCupel],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 1,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: true,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        25_000,
    );
    assert_converges(
        &a_report,
        "ESR violations for interrupted drain-timeout abort",
    );
    assert!(
        states_have_ready_reason(&a_states, "AbortingScrub"),
        "expected fault injection to hit AbortingScrub receipt"
    );
    assert!(
        states_have_ready_reason(&a_states, "ScrubAbandoned"),
        "expected drain timeout to complete via ScrubAbandoned"
    );

    // Part B: External target generation bump while fenced & draining aborts without deleting orphan.
    let mut bump_cluster = base_cluster_with(false, 3);
    bump_cluster.drain_on_fence = true;
    insert_diverged_orphan_world(&mut bump_cluster, 1);
    let (b_report, b_states) = explore_with_flags(
        Sim {
            cluster: bump_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 2,
            user_budget: 1,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 1,
            sibling_budget: 0,
            schedule_ticks_remaining: 1,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        20_000,
    );
    assert_converges(
        &b_report,
        "ESR violations for external target bump during drain",
    );
    assert!(
        states_have_ready_reason(&b_states, "ScrubAbandoned"),
        "expected external target generation bump while draining to abort via ScrubAbandoned"
    );
}

#[test]
fn esr_mid_shadow_invalidation_and_target_rollout_converge() {
    // Part A: Transient mid-shadow prod Gateway edit triggers SnapshotChanged invalidation and converges.
    let mut inv_cluster = base_cluster(false);
    insert_clean_gw_world(&mut inv_cluster);
    let (a_report, a_states) = explore_with_flags(
        Sim {
            cluster: inv_cluster,
            sandboxes: ModelSandboxBackend::new(true),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::MutateProdGateway,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 1,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        20_000,
    );
    assert_converges(&a_report, "ESR violations for mid-shadow invalidation");
    assert!(
        a_states.snapshot_invalidated,
        "expected mid-shadow prod mutation to traverse SnapshotChanged/SnapshotInvalidated"
    );

    // Part B1: Transient rollout wait finishes and converges.
    let mut rollout_cluster = base_cluster(false);
    insert_clean_gw_world(&mut rollout_cluster);
    rollout_cluster
        .inner
        .workloads
        .get_mut(&(TEST_NS.into(), TEST_TARGET.into()))
        .expect("target")
        .rollout_pending = true;
    let (b1_report, b1_states) = explore_with_flags(
        Sim {
            cluster: rollout_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(&b1_report, "ESR violations for transient target rollout");
    assert!(
        states_have_ready_reason(&b1_states, "WaitingTargetRollout"),
        "expected transient rollout to traverse WaitingTargetRollout"
    );

    // Part B2: Sticky rollout stall hits maxSettleTimeoutSeconds -> TargetUnavailable.
    let mut stall_cluster = base_cluster(false);
    insert_clean_gw_world(&mut stall_cluster);
    stall_cluster
        .inner
        .workloads
        .get_mut(&(TEST_NS.into(), TEST_TARGET.into()))
        .expect("target")
        .rollout_pending = true;
    let (b2_report, b2_states) = explore_with_flags(
        Sim {
            cluster: stall_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: true,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(&b2_report, "ESR violations for sticky rollout stall");
    assert!(
        states_have_ready_reason(&b2_states, "TargetUnavailable"),
        "expected sticky rollout stall to reach TargetUnavailable"
    );
}

#[test]
fn esr_sandbox_failure_and_prefence_guards_converge() {
    // Part A: ShadowPollStatus::Failed -> Inconclusive / SandboxFailed.
    let mut fail_cluster = base_cluster(false);
    insert_clean_gw_world(&mut fail_cluster);
    let fail_sb = ModelSandboxBackend::with_simulator(true, |_| ShadowPollStatus::Failed {
        reason: "apiserver crashed".into(),
    });
    let (a_report, a_states) = explore_with_flags(
        Sim {
            cluster: fail_cluster,
            sandboxes: fail_sb,
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        10_000,
    );
    assert_converges(&a_report, "ESR violations for SandboxFailed");
    assert!(
        states_have_ready_reason(&a_states, "SandboxFailed"),
        "expected failed shadow sandbox to record SandboxFailed"
    );

    // Part B1: MaxScrubOpsExceeded prevents fencing when orphan count exceeds max_scrub_ops.
    let mut cap_cluster = base_cluster_with(false, 3);
    insert_diverged_orphan_world(&mut cap_cluster, 2);
    let (b1_report, b1_states) = explore_with_flags(
        Sim {
            cluster: cap_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate, UserAction::DeleteCupel],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 1,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(&b1_report, "ESR violations for MaxScrubOpsExceeded");
    assert!(
        states_have_ready_reason(&b1_states, "MaxScrubOpsExceeded"),
        "expected MaxScrubOpsExceeded pre-fence guard"
    );

    // Part B2: ScrubUnauthorizedByTargetRbac prevents fencing when target SA lacks delete verb.
    let mut rbac_cluster = base_cluster_with(false, 3);
    insert_diverged_orphan_world(&mut rbac_cluster, 1);
    for rule in &mut rbac_cluster
        .inner
        .workloads
        .get_mut(&(TEST_NS.into(), TEST_TARGET.into()))
        .expect("target")
        .info
        .rbac_rules
    {
        if rule.resources.iter().any(|r| r == "services") {
            rule.verbs.retain(|v| v != "delete");
        }
    }
    let (b2_report, b2_states) = explore_with_flags(
        Sim {
            cluster: rbac_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate, UserAction::DeleteCupel],
            initial_replicas: 3,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        15_000,
    );
    assert_converges(
        &b2_report,
        "ESR violations for ScrubUnauthorizedByTargetRbac",
    );
    assert!(
        states_have_ready_reason(&b2_states, "ScrubUnauthorizedByTargetRbac"),
        "expected ScrubUnauthorizedByTargetRbac pre-fence guard"
    );
}

#[test]
fn esr_sibling_target_control_exclusion_converges() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let svc_gvr = GvrSelector::core("v1", "services");

    // Part A: Transient sibling fence colliding with missed-event bounce + write fault.
    let mut sib_cluster = base_cluster(false);
    sib_cluster.inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1},
            "spec": {"gatewayClassName": "minkgw"}
        }),
    ));
    let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");
    sib_cluster.heal_on_bounce = Some((
        svc_key.clone(),
        StoredObject::new(
            svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "gw-svc",
                    "namespace": "infra",
                    "uid": "svc-uid-healed",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "name": "gw",
                        "uid": "gw-uid-1",
                        "controller": true
                    }],
                    "managedFields": [{
                        "manager": TEST_TARGET,
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:spec": {"f:type": {}, "f:ports": {}}}
                    }]
                },
                "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
            }),
        ),
    ));
    let (a_report, a_states) = explore_with_flags(
        Sim {
            cluster: sib_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 2,
            user_budget: 1,
            restart_budget: 1,
            fault_budget: 1,
            target_bump_budget: 0,
            sibling_budget: 1,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        25_000,
    );
    assert_converges(&a_report, "ESR violations for sibling fence exclusion");
    assert!(
        states_have_ready_reason(&a_states, "WaitingSiblingFenceRelease")
            || states_have_ready_reason(&a_states, "WaitingSiblingTargetControl"),
        "expected sibling contention to traverse WaitingSibling* wait state"
    );

    // Part B: Sticky sibling circuit breaker is observed without claiming lock or clearing latch.
    let mut sticky_cluster = base_cluster_with(false, 0);
    insert_clean_gw_world(&mut sticky_cluster);
    {
        let w = sticky_cluster
            .inner
            .workloads
            .get_mut(&(TEST_NS.into(), TEST_TARGET.into()))
            .expect("target");
        w.annotations
            .insert(CIRCUIT_BROKEN_ANNOTATION.into(), "true".into());
        w.annotations
            .insert(CIRCUIT_BROKEN_BY_ANNOTATION.into(), SIBLING_OWNER.into());
        w.annotations
            .insert(CIRCUIT_BROKEN_GEN_ANNOTATION.into(), "1".into());
    }
    let (b_report, b_states) = explore_with_flags(
        Sim {
            cluster: sticky_cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::CreateRemediate,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 0,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: true,
        },
        15_000,
    );
    assert_converges(&b_report, "ESR violations for sticky sibling breaker");
    assert!(
        states_have_ready_reason(&b_states, "CircuitBroken"),
        "expected non-owning Cupel to report CircuitBroken on sibling breaker"
    );
}

#[test]
fn esr_mutation_steady_state_write_loop_detected() {
    let mut cluster = base_cluster(false);
    insert_clean_gw_world(&mut cluster);
    cluster.mutant = MutantMode::RewriteStatusAtRest;

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit],
            initial_replicas: 1,
            allow_scale_to_zero_circuit_break: true,
            max_scrub_ops: 10,
            max_remediation_attempts: 1,
            user_budget: 1,
            restart_budget: 0,
            fault_budget: 0,
            target_bump_budget: 0,
            sibling_budget: 0,
            schedule_ticks_remaining: 0,
            shadow_poll_budget: 0,
            drain_poll_budget: 0,
            sticky_shadow_timeout: false,
            sticky_drain_stall: false,
            sticky_rollout_stall: false,
            sticky_sibling_breaker: false,
        },
        10_000,
    );
    assert!(
        report_violations(&report)
            .iter()
            .any(|v| matches!(v, EsrViolation::WriteLoop { .. })),
        "expected EsrViolation::WriteLoop for steady-state status rewrite mutant, got: {:?}",
        report.outcome
    );
}

/// Random walks through scenarios with more events, faults, and restarts than
/// exhaustive search can afford, over parameters it holds fixed.
mod walks {
    use super::*;
    use cupeler::{Walk, WalkError, walk_model};
    use proptest::prelude::*;
    use proptest::test_runner::{RngAlgorithm, TestError, TestRng, TestRunner};

    /// Parameters that the exhaustive scenarios fix, plus larger budgets.
    #[derive(Clone, Debug)]
    struct Params {
        write_war: bool,
        orphans: usize,
        replicas: i32,
        allow_scale_to_zero: bool,
        max_scrub_ops: usize,
        max_remediation_attempts: u32,
        users: u8,
        restarts: u8,
        faults: u8,
        target_bumps: u8,
        siblings: u8,
        schedule_ticks: u8,
        shadow_polls: u8,
        drain_polls: u8,
        shadows_settle: bool,
        shadow_times_out: bool,
        drain_stalls: bool,
        rollout_stalls: bool,
    }

    fn params() -> impl Strategy<Value = Params> {
        let world = (any::<bool>(), 0..3usize, 0..4i32, any::<bool>());
        let policy = (any::<bool>(), 1..12usize, 0..3u32);
        let inputs = (1..12u8, 0..6u8, 0..6u8, 0..4u8, 0..4u8);
        let waits = (0..4u8, 0..4u8, 0..4u8);
        let stalls = prop::array::uniform3(prop::bool::weighted(0.2));
        (world, policy, inputs, waits, stalls).prop_map(|(world, policy, inputs, waits, stalls)| {
            Params {
                write_war: world.0,
                orphans: world.1,
                replicas: world.2,
                allow_scale_to_zero: policy.0,
                max_scrub_ops: policy.1,
                max_remediation_attempts: policy.2,
                users: inputs.0,
                restarts: inputs.1,
                faults: inputs.2,
                target_bumps: inputs.3,
                siblings: inputs.4,
                schedule_ticks: waits.0,
                shadow_polls: waits.1,
                drain_polls: waits.2,
                shadows_settle: world.3,
                shadow_times_out: stalls[0],
                drain_stalls: stalls[1],
                rollout_stalls: stalls[2],
            }
        })
    }

    impl Params {
        fn sim(&self) -> Sim {
            let mut cluster = base_cluster_with(self.write_war, self.replicas);
            if self.orphans == 0 {
                insert_clean_gw_world(&mut cluster);
            } else {
                insert_diverged_orphan_world(&mut cluster, self.orphans);
            }
            // A clean start assumes that whatever stalls was stalled all along.
            for workload in cluster.inner.workloads.values_mut() {
                workload.rollout_pending = self.rollout_stalls;
            }
            Sim {
                cluster,
                sandboxes: ModelSandboxBackend::new(self.shadows_settle || self.shadow_times_out),
                controller: ControllerState::default(),
                allowed_actions: vec![
                    UserAction::CreateAudit,
                    UserAction::CreateRemediate,
                    UserAction::SwitchToAudit,
                    UserAction::SwitchToRemediate,
                    UserAction::InjectInvalidSpec,
                    UserAction::RetargetMissingDeployment,
                    UserAction::MutateProdGateway,
                    UserAction::DeleteCupel,
                ],
                initial_replicas: self.replicas,
                allow_scale_to_zero_circuit_break: self.allow_scale_to_zero,
                max_scrub_ops: self.max_scrub_ops,
                max_remediation_attempts: self.max_remediation_attempts,
                user_budget: self.users,
                restart_budget: self.restarts,
                fault_budget: self.faults,
                target_bump_budget: self.target_bumps,
                sibling_budget: self.siblings,
                schedule_ticks_remaining: self.schedule_ticks,
                shadow_poll_budget: self.shadow_polls,
                drain_poll_budget: self.drain_polls,
                sticky_shadow_timeout: self.shadow_times_out,
                sticky_drain_stall: self.drain_stalls,
                sticky_rollout_stall: self.rollout_stalls,
                sticky_sibling_breaker: false,
            }
        }
    }

    fn choices() -> impl Strategy<Value = Vec<usize>> {
        prop::collection::vec(0..32usize, 0..120)
    }

    fn walk(
        params: &Params,
        mutant: MutantMode,
        choices: Vec<usize>,
    ) -> Result<Walk<Step, Sim>, WalkError<EsrViolation>> {
        let mut sim = params.sim();
        sim.cluster.mutant = mutant;
        sim.sandboxes.mutant = mutant;
        walk_model(sim, choices, ExploreConfig::default())
    }

    proptest! {
        #[test]
        fn reconciler_converges_after_long_random_runs(
            params in params(),
            choices in choices(),
        ) {
            walk(&params, MutantMode::None, choices)?;
        }
    }

    #[test]
    fn walks_catch_broken_controllers() {
        for mutant in [
            MutantMode::SkipSandboxTeardown,
            MutantMode::DropDurableFenceOwner,
            MutantMode::RewriteStatusAtRest,
        ] {
            let config = ProptestConfig {
                cases: 1000,
                failure_persistence: None,
                max_shrink_iters: 0,
                ..ProptestConfig::default()
            };
            let rng = TestRng::deterministic_rng(RngAlgorithm::ChaCha);
            let outcome = TestRunner::new_with_rng(config, rng).run(
                &(params(), choices()),
                |(params, choices)| {
                    walk(&params, mutant, choices)?;
                    Ok(())
                },
            );
            assert!(matches!(outcome, Err(TestError::Fail(..))), "{mutant:?}");
        }
    }
}
