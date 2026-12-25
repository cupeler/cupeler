//! Bounded MIP-0003 Eventually Stable Reconciliation (ESR) state-space
//! explorer verifying `cupeler`'s own [`reconcile_cupel`] loop.

use std::collections::{BTreeMap, HashMap};

use cupeler_core::canonical::canonicalize_value;
use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint, RbacRule};
use cupeler_core::hash::DeterministicHasher;
use cupeler_core::quiescence::ObservationFrame;
use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::{
    InMemorySandboxBackend, SandboxBackend, SandboxError, SandboxRequest, ShadowPollStatus,
};
use cupeler_types::{
    AssayMode, Cupel, CupelPhase, CupelSpec, CupelStatus, DiffPolicy, GvrSelector, ObjectKey,
    StatusStripRule, TargetRef,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::{Value, json};

use crate::esr_checker::{
    EdgeKind, EsrReport, EsrViolation, TransitionGraph, verify_transition_graph_with_invariant,
};
use crate::port::{
    CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION, ClusterPort,
    DEFAULT_PAUSE_ANNOTATION, FENCE_PLAN_ANNOTATION, InMemoryCluster, ObjectPreconditions,
    PRE_FENCE_REPLICAS_ANNOTATION, PersistedFencePlan, PortError, TargetExpectedRevision,
    TargetWorkloadState, TargetWorkloadStatus, WatchDelta,
};
use crate::reconciler::{
    CIRCUIT_BROKEN_ANNOTATION, FENCED_BY_ANNOTATION, MAX_FENCE_DRAIN_WAIT_SECS, ReconcileOutcome,
    reconcile_cupel,
};

const TEST_NS: &str = "minkgw-system";
const TEST_CUPEL: &str = "minkgw";
const TEST_TARGET: &str = "minkgw-controller";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum MutantMode {
    #[default]
    None,
    SkipSandboxTeardown,
    DropDurableFenceOwner,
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
            | Self::SiblingAcquireFence => EdgeKind::User,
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

fn hash_raw_json(v: &Value, h: &mut DeterministicHasher) {
    h.write_json(v);
}

impl Sim {
    fn digest(&self) -> u128 {
        let mut h = DeterministicHasher::new();

        h.write_u64(self.cluster.inner.now_secs);
        h.write_u8(self.cluster.fail_on_write_nth.unwrap_or(0));
        h.write_u8(match self.cluster.sticky_scrub_fault {
            None => 0,
            Some(StickyScrubFault::Forbidden) => 1,
            Some(StickyScrubFault::Conflict) => 2,
        });
        h.write_bool(self.cluster.drain_on_fence);
        h.write_bool(self.cluster.hot_loop_active);
        h.write_bool(self.cluster.heal_on_bounce.is_some());
        h.write_i32(self.initial_replicas);
        h.write_bool(self.allow_scale_to_zero_circuit_break);
        h.write_usize(self.max_scrub_ops);
        h.write_u64(u64::from(self.max_remediation_attempts));

        for ((ns, name), cupel) in &self.cluster.inner.cupels {
            h.write_str(ns);
            h.write_str(name);
            hash_raw_json(&serde_json::to_value(cupel).expect("cupel"), &mut h);
        }
        h.write_u8(0xa1);

        for ((ns, name), w) in &self.cluster.inner.workloads {
            h.write_str(ns);
            h.write_str(name);
            h.write_str(&w.uid);
            h.write_i64(w.generation);
            h.write_i32(w.replicas);
            h.write_bool(w.fence_drain_pending);
            h.write_i32(w.terminating_replicas.unwrap_or(-1));
            h.write_bool(w.write_war_active);
            h.write_bool(w.rollout_pending);
            h.write_i32(w.surge_replicas);
            h.write_usize(w.annotations.len());
            for (ak, av) in &w.annotations {
                h.write_str(ak);
                h.write_str(av);
            }
            h.write_usize(w.template_annotations.len());
            for (tk, tv) in &w.template_annotations {
                h.write_str(tk);
                h.write_str(tv);
            }
        }
        h.write_u8(0xa2);

        for (k, obj) in &self.cluster.inner.objects.objects {
            h.write_object_key(k);
            hash_raw_json(&obj.raw, &mut h);
        }
        h.write_u8(0xa3);

        for delta in &self.cluster.inner.watch_queue {
            match delta {
                WatchDelta::Upsert(c) => {
                    h.write_u8(1);
                    hash_raw_json(&serde_json::to_value(c).expect("delta"), &mut h);
                }
                WatchDelta::Deleted { namespace, name } => {
                    h.write_u8(2);
                    h.write_str(namespace);
                    h.write_str(name);
                }
            }
        }
        h.write_u8(0xa4);

        for (id, entry) in &self.sandboxes.inner.entries {
            h.write_str(id);
            h.write_str(&entry.info.assay_id);
            h.write_u64(entry.info.run_seq);
            h.write_str(&entry.info.sandbox_namespace);
            h.write_str(&entry.info.cupel_ns);
            h.write_str(&entry.info.cupel_name);
            h.write_i64(entry.info.started_generation);
            h.write_str(&entry.info.target_uid);
            h.write_i64(entry.info.target_generation);
            h.write_str(&entry.info.snapshot_digest);
            for (k, obj) in &entry.boot_seed.objects {
                h.write_object_key(k);
                hash_raw_json(&obj.raw, &mut h);
            }
            h.write_bool(entry.settling);
            match &entry.target_status {
                ShadowPollStatus::Settling { elapsed_secs } => {
                    h.write_u8(1);
                    h.write_u64(*elapsed_secs);
                }
                ShadowPollStatus::TimedOut { elapsed_secs } => {
                    h.write_u8(2);
                    h.write_u64(*elapsed_secs);
                }
                ShadowPollStatus::Failed { reason } => {
                    h.write_u8(4);
                    h.write_str(reason);
                }
                ShadowPollStatus::Quiescent(snap) => {
                    h.write_u8(3);
                    for (k, obj) in &snap.objects {
                        h.write_object_key(k);
                        hash_raw_json(&obj.raw, &mut h);
                    }
                }
            }
        }
        h.write_u8(0xa5);

        h.write_bool(self.controller.queued);
        h.write_bool(self.controller.error_retry_pending);
        match &self.controller.last_wait_advance_sig {
            Some((phase, reason)) => {
                h.write_u8(1);
                h.write_u8(*phase as u8);
                h.write_str(reason);
            }
            None => h.write_u8(0),
        }
        match self.controller.timer_pending {
            Some(ts) => {
                h.write_u8(1);
                h.write_u64(ts);
            }
            None => h.write_u8(0),
        }
        h.write_u8(self.user_budget);
        h.write_u8(self.restart_budget);
        h.write_u8(self.fault_budget);
        h.write_u8(self.target_bump_budget);
        h.write_u8(self.sibling_budget);
        h.write_u8(self.schedule_ticks_remaining);
        h.write_u8(self.shadow_poll_budget);
        h.write_u8(self.drain_poll_budget);
        h.write_bool(self.sticky_shadow_timeout);
        h.write_bool(self.sticky_drain_stall);
        h.write_bool(self.sticky_rollout_stall);
        h.write_bool(self.sticky_sibling_breaker);

        h.finish_u128()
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
                w.replicas, w.annotations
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

    fn apply(&mut self, step: &Step) {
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
                    }
                    Err(_) => {
                        self.controller.timer_pending =
                            Some(self.cluster.inner.now_secs.saturating_add(1));
                        self.controller.error_retry_pending = true;
                        self.controller.last_wait_advance_sig = None;
                    }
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
                            if self.schedule_ticks_remaining > 0 {
                                self.schedule_ticks_remaining -= 1;
                                if next_deadline > self.cluster.inner.now_secs {
                                    self.cluster.inner.now_secs = next_deadline;
                                }
                            }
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

    fn run_clean_start(mut fresh: Sim) -> String {
        for _ in 0..100 {
            let before = fresh.observable();
            let mut timers_left = 2usize;
            while let Some(step) = fresh
                .enabled()
                .into_iter()
                .find(|s| s.edge_kind().is_system())
            {
                if matches!(step, Step::TimerRequeue) {
                    if timers_left == 0 {
                        break;
                    }
                    timers_left -= 1;
                }
                fresh.apply(&step);
            }
            let only_timers = fresh
                .enabled()
                .iter()
                .all(|s| matches!(s, Step::TimerRequeue));
            if only_timers && fresh.observable() == before {
                return fresh.observable();
            }
        }
        panic!(
            "fresh cupeler oracle did not come to rest:\n{}",
            fresh.observable()
        );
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

fn explore_with_states(initial: Sim, max_states: usize) -> (EsrReport, Vec<Sim>) {
    let mut ids: HashMap<u128, usize> = HashMap::new();
    let initial_digest = initial.digest();
    let mut states = vec![initial];
    let mut graph = TransitionGraph::new(1);
    ids.insert(initial_digest, 0);

    let mut stack = vec![0usize];
    while let Some(id) = stack.pop() {
        let enabled = states[id].enabled();
        for step in enabled {
            let mut next = states[id].clone();
            next.apply(&step);
            let digest = next.digest();
            let next_id = match ids.get(&digest) {
                Some(&known) => known,
                None => {
                    let new_id = graph.add_node();
                    assert!(
                        new_id < max_states,
                        "INCONCLUSIVE: state space exceeded cap {max_states}"
                    );
                    ids.insert(digest, new_id);
                    states.push(next);
                    stack.push(new_id);
                    new_id
                }
            };
            let kind = step.edge_kind();
            graph.add_edge(id, next_id, step, kind);
        }
    }

    let mut oracle_cache: HashMap<u128, String> = HashMap::new();
    let report = verify_transition_graph_with_invariant(
        &mut graph,
        |id| states[id].observable(),
        |id| {
            let fresh = states[id].prepare_clean_start();
            let key = fresh.digest();
            oracle_cache
                .entry(key)
                .or_insert_with(|| Sim::run_clean_start(fresh))
                .clone()
        },
        |id| states[id].check_resting_invariant(),
    );
    (report, states)
}

fn explore(initial: Sim, max_states: usize) -> EsrReport {
    explore_with_states(initial, max_states).0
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
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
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
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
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
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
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
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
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
        report.violations.iter().any(|v| matches!(
            v,
            EsrViolation::InvariantViolation { detail, .. } if detail.contains("leaked active sandboxes")
        )),
        "expected InvariantViolation naming leaked sandbox, got: {:#?}",
        report.violations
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
        report.violations.iter().any(|v| matches!(
            v,
            EsrViolation::InvariantViolation { detail, .. } if detail.contains("left fenced/paused or wrong replica count")
        )),
        "expected InvariantViolation naming stuck fenced workload, got: {:#?}",
        report.violations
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
        assert!(
            report.violations.is_empty(),
            "ESR violations for initial_replicas={initial_replicas}: {:#?}",
            report.violations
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
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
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

    // Autonomous Step::TimerRequeue (with NO user clock-advance action) must
    // reach the 300s scheduled deadline, run a second periodic assay, and converge.
    let (report, states) = explore_with_states(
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
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
    let ran_second_assay = states.iter().any(|s| {
        s.cluster
            .inner
            .cupels
            .get(&(TEST_NS.into(), TEST_CUPEL.into()))
            .and_then(|c| c.status.as_ref())
            .is_some_and(|st| st.phase == CupelPhase::Converged && st.assay_run_counter >= 2)
    });
    assert!(
        ran_second_assay,
        "expected autonomous TimerRequeue to reach scheduled deadline and complete a 2nd assay without user clock advance"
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
        assert!(
            report.violations.is_empty(),
            "ESR violations for sticky={sticky:?}: {:#?}",
            report.violations
        );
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
    assert!(
        war_report.violations.is_empty(),
        "ESR violations for circuit-broken retarget/invalid: {:#?}",
        war_report.violations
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
    assert!(
        report.violations.is_empty(),
        "ESR violations during mid-drain mode switch: {:#?}",
        report.violations
    );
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
    let (to_report, to_states) = explore_with_states(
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
    assert!(
        to_report.violations.is_empty(),
        "ESR violations for ShadowTimedOut: {:#?}",
        to_report.violations
    );
    assert!(
        to_states.iter().any(|s| {
            s.cluster
                .inner
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                .and_then(|c| c.status.as_ref())
                .and_then(|st| st.last_assay.as_ref())
                .is_some_and(|a| a.verdict == cupeler_types::AssayVerdict::ShadowTimedOut)
        }),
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
    let (drain_report, drain_states) = explore_with_states(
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
    assert!(
        drain_report.violations.is_empty(),
        "ESR violations for MAX_FENCE_DRAIN_WAIT_SECS timeout: {:#?}",
        drain_report.violations
    );
    assert!(
        drain_states.iter().any(|s| {
            s.cluster
                .inner
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                .and_then(|c| c.status.as_ref())
                .is_some_and(|st| {
                    st.conditions
                        .iter()
                        .any(|c| c.type_ == "Ready" && c.reason == "ScrubAbandoned")
                })
        }),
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
    let (refine_report, refine_states) = explore_with_states(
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
    assert!(
        refine_report.violations.is_empty(),
        "ESR violations for RefiningFieldManagers: {:#?}",
        refine_report.violations
    );
    assert!(
        refine_states.iter().any(|s| {
            s.cluster
                .inner
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                .and_then(|c| c.status.as_ref())
                .is_some_and(|st| {
                    st.conditions
                        .iter()
                        .any(|c| c.type_ == "Ready" && c.reason == "RefiningFieldManagers")
                })
        }),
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

    let (report, states) = explore_with_states(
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
    assert!(
        report.violations.is_empty(),
        "ESR violations for BounceTargetPods with faults: {:#?}",
        report.violations
    );
    assert!(
        states.iter().any(|s| {
            s.cluster
                .inner
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                .and_then(|c| c.status.as_ref())
                .is_some_and(|st| st.pending_bounce.is_some())
        }),
        "expected ESR exploration to traverse write-ahead pendingBounce"
    );
    assert!(
        states.iter().any(|s| {
            s.cluster.inner.objects.get(&svc_key).is_some()
                && s.cluster
                    .inner
                    .cupels
                    .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                    .and_then(|c| c.status.as_ref())
                    .is_some_and(|st| st.phase == CupelPhase::Converged)
        }),
        "expected BounceTargetPods remediation to heal missing child and converge"
    );
}

fn states_have_ready_reason(states: &[Sim], reason: &str) -> bool {
    states.iter().any(|s| {
        s.cluster
            .inner
            .cupels
            .get(&(TEST_NS.into(), TEST_CUPEL.into()))
            .and_then(|c| c.status.as_ref())
            .is_some_and(|st| {
                st.conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.reason == reason)
            })
    })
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
    let (a_report, a_states) = explore_with_states(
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
    assert!(
        a_report.violations.is_empty(),
        "ESR violations for write-war audit/rearm: {:#?}",
        a_report.violations
    );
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
    let (b_report, b_states) = explore_with_states(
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
    assert!(
        b_report.violations.is_empty(),
        "ESR violations for pause-only breaker: {:#?}",
        b_report.violations
    );
    assert!(
        b_states.iter().any(|s| {
            let broken = s
                .cluster
                .inner
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                .and_then(|c| c.status.as_ref())
                .is_some_and(|st| st.phase == CupelPhase::CircuitBroken);
            let replicas = s
                .cluster
                .inner
                .workloads
                .get(&(TEST_NS.into(), TEST_TARGET.into()))
                .map(|w| w.replicas);
            broken && replicas == Some(3)
        }),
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
    let (c_report, c_states) = explore_with_states(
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
    assert!(
        c_report.violations.is_empty(),
        "ESR violations for SingleControllerHotLoop: {:#?}",
        c_report.violations
    );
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
    let (a_report, a_states) = explore_with_states(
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
    assert!(
        a_report.violations.is_empty(),
        "ESR violations for interrupted drain-timeout abort: {:#?}",
        a_report.violations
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
    let (b_report, b_states) = explore_with_states(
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
    assert!(
        b_report.violations.is_empty(),
        "ESR violations for external target bump during drain: {:#?}",
        b_report.violations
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
    let (a_report, a_states) = explore_with_states(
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
    assert!(
        a_report.violations.is_empty(),
        "ESR violations for mid-shadow invalidation: {:#?}",
        a_report.violations
    );
    assert!(
        a_states.iter().any(|s| {
            s.cluster
                .inner
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                .and_then(|c| c.status.as_ref())
                .is_some_and(|st| {
                    st.conditions
                        .iter()
                        .any(|c| c.type_ == "SnapshotChanged" && c.reason == "SnapshotInvalidated")
                })
        }),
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
    let (b1_report, b1_states) = explore_with_states(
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
    assert!(
        b1_report.violations.is_empty(),
        "ESR violations for transient target rollout: {:#?}",
        b1_report.violations
    );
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
    let (b2_report, b2_states) = explore_with_states(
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
    assert!(
        b2_report.violations.is_empty(),
        "ESR violations for sticky rollout stall: {:#?}",
        b2_report.violations
    );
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
    let (a_report, a_states) = explore_with_states(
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
    assert!(
        a_report.violations.is_empty(),
        "ESR violations for SandboxFailed: {:#?}",
        a_report.violations
    );
    assert!(
        states_have_ready_reason(&a_states, "SandboxFailed"),
        "expected failed shadow sandbox to record SandboxFailed"
    );

    // Part B1: MaxScrubOpsExceeded prevents fencing when orphan count exceeds max_scrub_ops.
    let mut cap_cluster = base_cluster_with(false, 3);
    insert_diverged_orphan_world(&mut cap_cluster, 2);
    let (b1_report, b1_states) = explore_with_states(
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
    assert!(
        b1_report.violations.is_empty(),
        "ESR violations for MaxScrubOpsExceeded: {:#?}",
        b1_report.violations
    );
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
    let (b2_report, b2_states) = explore_with_states(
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
    assert!(
        b2_report.violations.is_empty(),
        "ESR violations for ScrubUnauthorizedByTargetRbac: {:#?}",
        b2_report.violations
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
    let (a_report, a_states) = explore_with_states(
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
    assert!(
        a_report.violations.is_empty(),
        "ESR violations for sibling fence exclusion: {:#?}",
        a_report.violations
    );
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
    let (b_report, b_states) = explore_with_states(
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
    assert!(
        b_report.violations.is_empty(),
        "ESR violations for sticky sibling breaker: {:#?}",
        b_report.violations
    );
    assert!(
        states_have_ready_reason(&b_states, "CircuitBroken"),
        "expected non-owning Cupel to report CircuitBroken on sibling breaker"
    );
}
