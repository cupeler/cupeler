//! Bounded MIP-0003 Eventually Stable Reconciliation (ESR) state-space
//! explorer verifying `cupeler`'s own [`reconcile_cupel`] loop.

use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

use cupeler_core::canonical::canonicalize_value;
use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint, RbacRule};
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
    PRE_FENCE_REPLICAS_ANNOTATION, PortError, RESTARTED_GEN_ANNOTATION, TargetWorkloadState,
    TargetWorkloadStatus, WatchDelta,
};
use crate::reconciler::{
    CIRCUIT_BROKEN_ANNOTATION, FENCED_BY_ANNOTATION, ReconcileOutcome, reconcile_cupel,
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
    AdvanceScheduleClock,
    DeleteCupel,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Step {
    User(UserAction),
    InjectNextWriteFault,
    ControllerRestart,
    WatchCupel,
    ReconcileCupel,
    SandboxAdvance,
    DrainFencedPods,
    TimerRequeue,
}

impl Step {
    fn edge_kind(&self) -> EdgeKind {
        match self {
            Self::User(_) | Self::InjectNextWriteFault | Self::ControllerRestart => EdgeKind::User,
            Self::TimerRequeue => EdgeKind::SystemTimer,
            Self::WatchCupel
            | Self::ReconcileCupel
            | Self::SandboxAdvance
            | Self::DrainFencedPods => EdgeKind::System,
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

/// Sandbox backend wrapper plugging [`simulate_shadow`] into
/// [`SandboxBackend::ensure_sandbox`] and supporting [`MutantMode::SkipSandboxTeardown`].
#[derive(Clone, Debug, Default)]
struct ModelSandboxBackend {
    inner: InMemorySandboxBackend,
    mutant: MutantMode,
}

impl SandboxBackend for ModelSandboxBackend {
    fn ensure_sandbox(
        &mut self,
        req: SandboxRequest,
    ) -> Result<cupeler_sandbox::backend::ActiveSandboxInfo, SandboxError> {
        if let Some(existing) = self.inner.entries.get(&req.assay_id) {
            return Ok(existing.info.clone());
        }
        let shadow_out = simulate_shadow(&req.seed);
        let info = cupeler_sandbox::backend::ActiveSandboxInfo {
            assay_id: req.assay_id.clone(),
            run_seq: req.run_seq,
            sandbox_namespace: req.sandbox_namespace,
            cupel_ns: req.cupel_ns,
            cupel_name: req.cupel_name,
            started_generation: req.started_generation,
            target_uid: req.target_uid,
            target_generation: req.target_generation,
            snapshot_digest: req.snapshot_digest,
        };
        self.inner.entries.insert(
            req.assay_id,
            cupeler_sandbox::backend::InMemorySandboxEntry {
                info: info.clone(),
                boot_seed: std::sync::Arc::clone(&req.seed),
                target_status: ShadowPollStatus::Quiescent(shadow_out),
                settling: self.inner.start_settling,
            },
        );
        Ok(info)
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
    ) -> Vec<cupeler_sandbox::backend::ActiveSandboxInfo> {
        self.inner.active_sandboxes(cupel_ns, cupel_name)
    }

    fn boot_seed(
        &self,
        assay_id: &str,
    ) -> Option<std::sync::Arc<cupeler_core::sanitize::SanitizedSeed>> {
        self.inner.boot_seed(assay_id)
    }
}

/// Model cluster wrapper adding generalized port write-fault injection, sticky
/// scrub faults, and [`MutantMode::DropDurableFenceOwner`] on top of [`InMemoryCluster`].
#[derive(Clone, Debug, Default)]
struct ModelClusterPort {
    inner: InMemoryCluster,
    fail_next_write: bool,
    sticky_scrub_fault: Option<StickyScrubFault>,
    mutant: MutantMode,
}

impl ModelClusterPort {
    fn consume_fault(&mut self) -> Result<(), PortError> {
        if self.fail_next_write {
            self.fail_next_write = false;
            return Err(PortError::Transport(
                "injected transient port write fault".into(),
            ));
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
        pause_annotation: &str,
        fenced_by: Option<&str>,
        fence_plan_json: Option<&str>,
    ) -> Result<(), PortError> {
        self.consume_fault()?;
        self.inner
            .apply_target_fence(ns, target_ref, pause_annotation, fenced_by, fence_plan_json)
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
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.consume_fault()?;
        self.inner.bounce_target_pods(ns, target_ref, restart_token)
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
        self.consume_fault()?;
        self.inner.circuit_break_target(
            ns,
            target_ref,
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
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.check_sticky_scrub_fault()?;
        self.consume_fault()?;
        self.inner
            .delete_object(target_ns, target_ref, key, preconditions)
    }

    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.check_sticky_scrub_fault()?;
        self.consume_fault()?;
        self.inner
            .strip_object_status(target_ns, target_ref, key, rules, preconditions)
    }
}

#[derive(Clone, Debug, Default)]
struct ControllerState {
    cache: Option<Cupel>,
    queued: bool,
    timer_pending: Option<u64>,
}

#[derive(Clone)]
struct Sim {
    cluster: ModelClusterPort,
    sandboxes: ModelSandboxBackend,
    controller: ControllerState,
    allowed_actions: Vec<UserAction>,
    initial_replicas: i32,
    user_budget: u8,
    restart_budget: u8,
    fault_budget: u8,
}

struct TwinHasher(DefaultHasher, DefaultHasher);

impl Default for TwinHasher {
    fn default() -> Self {
        let mut second = DefaultHasher::new();
        second.write_u8(0x5a);
        Self(DefaultHasher::new(), second)
    }
}

impl Hasher for TwinHasher {
    fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
        self.1.write(bytes);
    }

    fn finish(&self) -> u64 {
        self.0.finish()
    }
}

impl TwinHasher {
    fn finish_u128(&self) -> u128 {
        ((u128::from(self.0.finish())) << 64) | u128::from(self.1.finish())
    }
}

fn hash_canonical_json(v: &Value, h: &mut impl Hasher) {
    canonicalize_value(v, false).to_string().hash(h);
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
        if let Some(active) = st.get_mut("activeAssay").and_then(Value::as_object_mut) {
            normalize_summary_json(active);
            if active.contains_key("runSeq") {
                active.insert("runSeq".into(), Value::from(0));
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

impl Sim {
    fn digest(&self) -> u128 {
        let mut h = TwinHasher::default();

        self.cluster.inner.now_secs.hash(&mut h);
        self.cluster.fail_next_write.hash(&mut h);
        self.cluster.sticky_scrub_fault.hash(&mut h);
        self.initial_replicas.hash(&mut h);

        for (k, cupel) in &self.cluster.inner.cupels {
            k.hash(&mut h);
            hash_canonical_json(&serde_json::to_value(cupel).expect("cupel"), &mut h);
        }
        0xa1u8.hash(&mut h);

        for (k, w) in &self.cluster.inner.workloads {
            k.hash(&mut h);
            w.uid.hash(&mut h);
            w.generation.hash(&mut h);
            w.replicas.hash(&mut h);
            w.fence_drain_pending.hash(&mut h);
            w.terminating_replicas.hash(&mut h);
            w.write_war_active.hash(&mut h);
            w.rollout_pending.hash(&mut h);
            w.surge_replicas.hash(&mut h);
            w.annotations.hash(&mut h);
            // Only preserve whether a restart was requested, not transient assay id strings
            w.template_annotations
                .contains_key(RESTARTED_GEN_ANNOTATION)
                .hash(&mut h);
        }
        0xa2u8.hash(&mut h);

        for (k, obj) in &self.cluster.inner.objects.objects {
            k.hash(&mut h);
            hash_canonical_json(&obj.raw, &mut h);
        }
        0xa3u8.hash(&mut h);

        for delta in &self.cluster.inner.watch_queue {
            match delta {
                WatchDelta::Upsert(c) => {
                    1u8.hash(&mut h);
                    hash_canonical_json(&serde_json::to_value(c).expect("delta"), &mut h);
                }
                WatchDelta::Deleted { namespace, name } => {
                    2u8.hash(&mut h);
                    namespace.hash(&mut h);
                    name.hash(&mut h);
                }
            }
        }
        0xa4u8.hash(&mut h);

        for (id, entry) in &self.sandboxes.inner.entries {
            id.hash(&mut h);
            entry.info.hash(&mut h);
            for (k, obj) in &entry.boot_seed.objects {
                k.hash(&mut h);
                hash_canonical_json(&obj.raw, &mut h);
            }
            entry.settling.hash(&mut h);
            match &entry.target_status {
                ShadowPollStatus::Settling { elapsed_secs } => {
                    1u8.hash(&mut h);
                    elapsed_secs.hash(&mut h);
                }
                ShadowPollStatus::TimedOut { elapsed_secs } => {
                    2u8.hash(&mut h);
                    elapsed_secs.hash(&mut h);
                }
                ShadowPollStatus::Failed { reason } => {
                    4u8.hash(&mut h);
                    reason.hash(&mut h);
                }
                ShadowPollStatus::Quiescent(snap) => {
                    3u8.hash(&mut h);
                    for (k, obj) in &snap.objects {
                        k.hash(&mut h);
                        hash_canonical_json(&obj.raw, &mut h);
                    }
                }
            }
        }
        0xa5u8.hash(&mut h);

        if let Some(c) = &self.controller.cache {
            1u8.hash(&mut h);
            hash_canonical_json(&serde_json::to_value(c).expect("cache"), &mut h);
        } else {
            0u8.hash(&mut h);
        }
        self.controller.queued.hash(&mut h);
        self.controller.timer_pending.hash(&mut h);
        self.user_budget.hash(&mut h);
        self.restart_budget.hash(&mut h);
        self.fault_budget.hash(&mut h);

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
        let phase = cupel.status.as_ref().map(|s| s.phase);
        if phase != Some(CupelPhase::RunningShadow) && !active_sandboxes.is_empty() {
            return Some(format!(
                "active sandboxes present outside RunningShadow (phase={phase:?}): {}",
                active_sandboxes.join(", ")
            ));
        }
        if !matches!(
            phase,
            Some(CupelPhase::Remediating | CupelPhase::CircuitBroken)
        ) {
            if let Some(lock) = cupel
                .status
                .as_ref()
                .and_then(|s| s.active_target_lock.as_ref())
            {
                return Some(format!(
                    "leaked activeTargetLock outside Remediating/CircuitBroken (phase={phase:?}): {lock:?}"
                ));
            }
            for ((ns, name), w) in &self.cluster.inner.workloads {
                if w.replicas != self.initial_replicas
                    || w.annotations.contains_key(FENCED_BY_ANNOTATION)
                    || w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION)
                    || w.annotations.contains_key(FENCE_PLAN_ANNOTATION)
                    || w.annotations.contains_key(DEFAULT_PAUSE_ANNOTATION)
                {
                    return Some(format!(
                        "workload {ns}/{name} left fenced/paused or wrong replica count at rest (phase={phase:?}): replicas={}, anns={:?}",
                        w.replicas, w.annotations
                    ));
                }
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
                    UserAction::AdvanceScheduleClock => live.is_some_and(|c| {
                        c.metadata.deletion_timestamp.is_none()
                            && c.status
                                .as_ref()
                                .is_some_and(|s| s.next_assay_at_secs.is_some())
                    }),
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
            && !self.cluster.fail_next_write
            && (self.controller.queued || !self.cluster.inner.watch_queue.is_empty())
        {
            steps.push(Step::InjectNextWriteFault);
        }

        if self.restart_budget > 0
            && (self.controller.cache.is_some()
                || self.controller.queued
                || self.controller.timer_pending.is_some())
        {
            steps.push(Step::ControllerRestart);
        }

        if !self.cluster.inner.watch_queue.is_empty() {
            steps.push(Step::WatchCupel);
        }
        if self.controller.queued {
            steps.push(Step::ReconcileCupel);
        }
        if self.sandboxes.inner.entries.values().any(|e| e.settling) {
            steps.push(Step::SandboxAdvance);
        }
        let has_draining_pods = self.cluster.inner.workloads.values().any(|w| {
            w.replicas == 0
                && (w.fence_drain_pending || w.terminating_replicas.is_some_and(|t| t > 0))
        });
        if has_draining_pods {
            steps.push(Step::DrainFencedPods);
        }

        // Timed requeues come due only when no non-timer system step is ready.
        let non_timer_ready = !self.cluster.inner.watch_queue.is_empty()
            || self.controller.queued
            || self.sandboxes.inner.entries.values().any(|e| e.settling)
            || has_draining_pods;
        if !non_timer_ready && self.controller.timer_pending.is_some() {
            steps.push(Step::TimerRequeue);
        }

        steps
    }

    fn apply(&mut self, step: &Step) {
        match step {
            Step::User(action) => {
                self.user_budget -= 1;
                match action {
                    UserAction::CreateAudit => {
                        self.cluster
                            .inner
                            .upsert_cupel(make_cupel(AssayMode::Audit));
                    }
                    UserAction::CreateRemediate => {
                        self.cluster
                            .inner
                            .upsert_cupel(make_cupel(AssayMode::Remediate));
                    }
                    UserAction::SwitchToAudit => {
                        self.cluster
                            .inner
                            .upsert_cupel(make_cupel(AssayMode::Audit));
                    }
                    UserAction::SwitchToRemediate => {
                        self.cluster
                            .inner
                            .upsert_cupel(make_cupel(AssayMode::Remediate));
                    }
                    UserAction::InjectInvalidSpec => {
                        let mut c = self
                            .cluster
                            .inner
                            .cupels
                            .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                            .cloned()
                            .unwrap_or_else(|| make_cupel(AssayMode::Remediate));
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
                            .unwrap_or_else(|| make_cupel(AssayMode::Remediate));
                        c.spec.target_ref.name = "missing-controller".into();
                        self.cluster.inner.upsert_cupel(c);
                    }
                    UserAction::AdvanceScheduleClock => {
                        self.cluster.inner.now_secs =
                            self.cluster.inner.now_secs.saturating_add(300);
                        self.controller.timer_pending = Some(self.cluster.inner.now_secs);
                    }
                    UserAction::DeleteCupel => {
                        self.cluster.inner.request_delete_cupel(TEST_NS, TEST_CUPEL);
                    }
                }
            }
            Step::InjectNextWriteFault => {
                self.fault_budget -= 1;
                self.cluster.fail_next_write = true;
            }
            Step::ControllerRestart => {
                self.restart_budget -= 1;
                self.controller = ControllerState::default();
                self.cluster.inner.enqueue_initial_list();
            }
            Step::WatchCupel => {
                if let Some(delta) = self.cluster.inner.watch_queue.pop_front() {
                    match delta {
                        WatchDelta::Upsert(cupel) => {
                            self.controller.cache = Some(*cupel);
                            self.controller.queued = true;
                        }
                        WatchDelta::Deleted { .. } => {
                            self.controller.cache = None;
                            self.controller.queued = false;
                            self.controller.timer_pending = None;
                        }
                    }
                }
            }
            Step::ReconcileCupel => {
                self.controller.queued = false;
                self.controller.timer_pending = None;
                match reconcile_cupel(TEST_NS, TEST_CUPEL, &mut self.cluster, &mut self.sandboxes) {
                    Ok(ReconcileOutcome::AwaitChange) => {}
                    Ok(ReconcileOutcome::RequeueImmediate) => {
                        self.controller.queued = true;
                    }
                    Ok(ReconcileOutcome::RequeueAfterSecs(secs)) => {
                        self.controller.timer_pending =
                            Some(self.cluster.inner.now_secs.saturating_add(secs));
                    }
                    Err(_) => {
                        self.controller.timer_pending =
                            Some(self.cluster.inner.now_secs.saturating_add(1));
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
            Step::TimerRequeue => {
                let _due_hint = self.controller.timer_pending.take();
                if let Some(c) = self
                    .cluster
                    .inner
                    .cupels
                    .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                    && let Some(rem_ts) = c.status.as_ref().and_then(|s| s.last_remediation_at_secs)
                {
                    let quiet_due = rem_ts.saturating_add(c.spec.prod_quiet_period_seconds);
                    if self.cluster.inner.now_secs < quiet_due {
                        self.cluster.inner.now_secs = quiet_due;
                    }
                }
                self.controller.queued = true;
            }
        }
    }

    fn clean_start_oracle(&self) -> String {
        let mut fresh = self.clone();
        fresh.user_budget = 0;
        fresh.restart_budget = 0;
        fresh.fault_budget = 0;
        fresh.cluster.fail_next_write = false;
        fresh.cluster.mutant = MutantMode::None;
        fresh.sandboxes.mutant = MutantMode::None;
        fresh.sandboxes.inner.entries.clear();
        fresh.sandboxes.inner.start_settling = false;
        fresh.controller = ControllerState::default();

        for cupel in fresh.cluster.inner.cupels.values_mut() {
            cupel.status = None;
        }
        for w in fresh.cluster.inner.workloads.values_mut() {
            w.annotations.remove(CIRCUIT_BROKEN_ANNOTATION);
            w.annotations.remove(CIRCUIT_BROKEN_BY_ANNOTATION);
            w.annotations.remove(CIRCUIT_BROKEN_GEN_ANNOTATION);
            w.annotations.remove(FENCED_BY_ANNOTATION);
            w.annotations.remove(PRE_FENCE_REPLICAS_ANNOTATION);
            w.annotations.remove(FENCE_PLAN_ANNOTATION);
            w.annotations.remove(DEFAULT_PAUSE_ANNOTATION);
            w.fence_drain_pending = false;
            w.terminating_replicas = None;
            w.replicas = fresh.initial_replicas;
        }
        fresh.cluster.inner.enqueue_initial_list();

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
        },
    );
    ModelClusterPort {
        inner: cluster,
        fail_next_write: false,
        sticky_scrub_fault: None,
        mutant: MutantMode::None,
    }
}

fn explore(initial: Sim, max_states: usize) -> EsrReport {
    let mut ids: HashMap<u128, usize> = HashMap::new();
    let mut states = vec![initial.clone()];
    let mut graph = TransitionGraph::new(1);
    ids.insert(initial.digest(), 0);

    let mut stack = vec![(0usize, initial)];
    while let Some((id, sim)) = stack.pop() {
        for step in sim.enabled() {
            let mut next = sim.clone();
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
                    states.push(next.clone());
                    stack.push((new_id, next));
                    new_id
                }
            };
            let kind = step.edge_kind();
            graph.add_edge(id, next_id, step, kind);
        }
    }

    verify_transition_graph_with_invariant(
        &mut graph,
        |id| states[id].observable(),
        |id| states[id].clean_start_oracle(),
        |id| states[id].check_resting_invariant(),
    )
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
            sandboxes: ModelSandboxBackend {
                inner: InMemorySandboxBackend {
                    start_settling: true,
                    ..Default::default()
                },
                mutant: MutantMode::None,
            },
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::CreateRemediate,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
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
            sandboxes: ModelSandboxBackend {
                inner: InMemorySandboxBackend {
                    start_settling: false,
                    ..Default::default()
                },
                mutant: MutantMode::None,
            },
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::SwitchToRemediate,
                UserAction::CreateRemediate,
            ],
            initial_replicas: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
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
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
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
            sandboxes: ModelSandboxBackend {
                inner: InMemorySandboxBackend {
                    start_settling: true,
                    ..Default::default()
                },
                mutant: MutantMode::None,
            },
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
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
    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend {
                inner: InMemorySandboxBackend {
                    start_settling: true,
                    ..Default::default()
                },
                mutant: MutantMode::SkipSandboxTeardown,
            },
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            initial_replicas: 1,
            user_budget: 2,
            restart_budget: 0,
            fault_budget: 0,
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
            user_budget: 1,
            restart_budget: 1,
            fault_budget: 0,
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
                user_budget: 2,
                restart_budget: 1,
                fault_budget: 1,
            },
            20_000,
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
    // SpecMismatch that max_remediation_attempts must bound cleanly.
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
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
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

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::AdvanceScheduleClock,
                UserAction::DeleteCupel,
            ],
            initial_replicas: 1,
            user_budget: 3,
            restart_budget: 1,
            fault_budget: 0,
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
                user_budget: 2,
                restart_budget: 1,
                fault_budget: 0,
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
            user_budget: 3,
            restart_budget: 1,
            fault_budget: 1,
        },
        25_000,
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
    cluster
        .inner
        .workloads
        .get_mut(&(TEST_NS.into(), TEST_TARGET.into()))
        .expect("w")
        .fence_drain_pending = true;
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
            user_budget: 2,
            restart_budget: 1,
            fault_budget: 0,
        },
        20_000,
    );
    assert!(
        report.violations.is_empty(),
        "ESR violations during mid-drain mode switch: {:#?}",
        report.violations
    );
}
