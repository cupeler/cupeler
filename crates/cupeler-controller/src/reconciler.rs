//! Reconciliation state machine for `Cupel` (`cupeler.org/v1alpha1`)
//! resources.
//!
//! Every transition derives exclusively from durable cluster state
//! (`Cupel` metadata/status, active `cupeler-assay-*` sandboxes, and durable
//! `cupeler.org/fenced-by` / `cupeler.org/circuit-broken` annotations on the
//! target workload), so mid-flight controller restarts recover deterministically.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use cupeler_core::diff::diff_observables_with_shadow_writes;
use cupeler_core::discovery::{
    ControllerTargetInfo, DiscoveredFootprint, discover_footprint, validate_discovery_rbac,
};
use cupeler_core::ownership::observe_shadow_writes;
use cupeler_core::quiescence::{QuiescenceVerdict, evaluate_quiescence};
use cupeler_core::remediate::{
    RemediationStep, plan_divergence_remediation, plan_oscillation_remediation,
};
use cupeler_core::sanitize::{SanitizedSeed, sanitize_snapshot};
use cupeler_core::snapshot::{ClusterSnapshot, FieldPathSegment};
use cupeler_sandbox::backend::{SandboxBackend, SandboxError, SandboxRequest, ShadowPollStatus};
use cupeler_types::{
    ActiveAssayStatus, ActiveTargetLock, AssayMode, AssaySummary, AssayVerdict, Cupel,
    CupelCondition, CupelPhase, CupelSpec, CupelStatus, DriftClass, ObjectKey,
    RemediationActionKind, ResourceDivergence, TargetRef,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;

pub use crate::port::{CIRCUIT_BROKEN_ANNOTATION, FENCED_BY_ANNOTATION};
use crate::port::{
    CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION, ClusterPort,
    FENCE_PLAN_ANNOTATION, PersistedFencePlan, PersistedScrubAction, PortError,
    TargetWorkloadStatus,
};

/// Finalizer placed on every `Cupel` to guarantee sandbox and fence cleanup.
pub const FINALIZER_NAME: &str = "cupeler.org/finalizer";
/// Minimum resourceVersion churn events within `prodQuietPeriodSeconds` required
/// to classify write churn as an active oscillation/write war.
pub const PROD_OSCILLATION_CHURN_THRESHOLD: usize = 3;
/// Maximum consecutive snapshot-changed invalidations before backing off cleanly.
pub const MAX_SNAPSHOT_INVALIDATIONS: u32 = 3;
/// Maximum seconds to wait for fenced target Pods to terminate before aborting scrub and unfencing.
pub const MAX_FENCE_DRAIN_WAIT_SECS: u64 = 120;

/// Scheduling outcome returned by [`reconcile_cupel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// No further action until a watched object changes.
    AwaitChange,
    /// Re-run reconciliation immediately (e.g., after adding finalizer or scrubbing).
    RequeueImmediate,
    /// Re-run reconciliation after waiting `secs` seconds.
    RequeueAfterSecs(u64),
}

struct ReconcileCtx<'a> {
    cupel: &'a Cupel,
    ns: &'a str,
    name: &'a str,
    owner_tag: String,
    target_ns: &'a str,
    rv: Option<&'a str>,
    generation: i64,
    pause_annotation: &'a str,
    now: u64,
    prev_status: Option<&'a CupelStatus>,
    prev_counter: u64,
    prev_rem_gen: Option<i64>,
    prev_rem_attempts: u32,
    prev_last_rem_at: Option<u64>,
    prev_active_assay: Option<&'a ActiveAssayStatus>,
    prev_target_lock: Option<&'a ActiveTargetLock>,
    lock_verified_absent: bool,
    prev_snapshot_invalidations: u32,
    prev_observed_managers: Vec<String>,
    prev_observed_managers_target_uid: Option<String>,
    prev_observed_managers_target_gen: Option<i64>,
    active_target_id: Option<(String, i64)>,
    target_changed: bool,
    prev_has_wildcard_rbac: bool,
    prev_has_unversioned_crd: bool,
}

impl<'a> ReconcileCtx<'a> {
    fn from_cupel(cupel: &'a Cupel, ns: &'a str, name: &'a str, now: u64) -> Self {
        let generation = cupel.metadata.generation.unwrap_or(1);
        let prev_status = cupel.status.as_ref();
        let prev_active_assay = prev_status.and_then(|s| s.active_assay.as_ref());
        let same_gen = prev_status
            .and_then(|s| s.observed_generation)
            .is_none_or(|g| g == generation)
            && prev_active_assay.is_none_or(|a| a.started_generation == generation);
        let prev_has_wildcard_rbac = prev_status.is_some_and(|s| s.discovery_has_wildcard_rbac);
        let prev_has_unversioned_crd = prev_status.is_some_and(|s| s.discovery_has_unversioned_crd);
        let prev_observed_managers =
            prev_status.map_or_else(Vec::new, |s| s.observed_field_managers.clone());
        let prev_observed_managers_target_uid =
            prev_status.and_then(|s| s.observed_managers_target_uid.clone());
        let prev_observed_managers_target_gen =
            prev_status.and_then(|s| s.observed_managers_target_generation);
        let prev_snapshot_invalidations = if same_gen {
            prev_status.map_or(0, |s| s.snapshot_invalidation_count)
        } else {
            0
        };
        Self {
            cupel,
            ns,
            name,
            owner_tag: format!("{ns}/{name}"),
            target_ns: cupel.spec.target_ref.namespace.as_deref().unwrap_or(ns),
            rv: cupel.metadata.resource_version.as_deref(),
            generation,
            pause_annotation: &cupel.spec.remediation.pause_annotation,
            now,
            prev_status,
            prev_counter: prev_status.map_or(0, |s| s.assay_run_counter),
            prev_rem_gen: prev_status.and_then(|s| s.remediation_generation),
            prev_rem_attempts: prev_status.map_or(0, |s| s.remediation_attempts),
            prev_last_rem_at: prev_status.and_then(|s| s.last_remediation_at_secs),
            prev_active_assay,
            prev_target_lock: prev_status.and_then(|s| s.active_target_lock.as_ref()),
            lock_verified_absent: false,
            prev_snapshot_invalidations,
            prev_observed_managers,
            prev_observed_managers_target_uid,
            prev_observed_managers_target_gen,
            active_target_id: None,
            target_changed: false,
            prev_has_wildcard_rbac,
            prev_has_unversioned_crd,
        }
    }

    fn reusable_observed_managers(
        &self,
        target_st: &TargetWorkloadStatus,
        target_changed: bool,
    ) -> &[String] {
        if !target_changed
            && !self.prev_observed_managers.is_empty()
            && self.prev_observed_managers_target_uid.as_deref() == Some(target_st.uid.as_str())
            && self.prev_observed_managers_target_gen == Some(target_st.generation)
        {
            &self.prev_observed_managers
        } else {
            &[]
        }
    }

    fn prev_conditions(&self) -> &[CupelCondition] {
        self.prev_status.map_or(&[], |s| s.conditions.as_slice())
    }

    fn last_assay(&self) -> Option<AssaySummary> {
        self.prev_status.and_then(|s| s.last_assay.clone())
    }

    fn current_target_lock(&self) -> ActiveTargetLock {
        let mut target_ref = self.cupel.spec.target_ref.clone();
        target_ref.namespace = Some(self.target_ns.to_string());
        ActiveTargetLock {
            target_namespace: self.target_ns.to_string(),
            target_ref,
            pause_annotation: self.pause_annotation.to_string(),
        }
    }

    fn status(&'a self, phase: CupelPhase) -> StatusBuilder<'a> {
        let default_lock = if self.lock_verified_absent {
            None
        } else {
            self.prev_target_lock.cloned()
        };
        let carry_managers = !self.target_changed
            && !self.prev_observed_managers.is_empty()
            && self.active_target_id.as_ref().is_some_and(|(uid, gen_n)| {
                self.prev_observed_managers_target_uid.as_deref() == Some(uid.as_str())
                    && self.prev_observed_managers_target_gen == Some(*gen_n)
            });
        let (
            observed_field_managers,
            observed_managers_target_uid,
            observed_managers_target_generation,
        ) = if carry_managers {
            (
                self.prev_observed_managers.clone(),
                self.prev_observed_managers_target_uid.clone(),
                self.prev_observed_managers_target_gen,
            )
        } else {
            (Vec::new(), None, None)
        };
        StatusBuilder {
            ctx: self,
            phase,
            observed_generation: None,
            assay_run_counter: self.prev_counter,
            active_assay: None,
            active_target_lock: default_lock,
            snapshot_invalidation_count: self.prev_snapshot_invalidations,
            observed_field_managers,
            observed_managers_target_uid,
            observed_managers_target_generation,
            last_assay: self.last_assay(),
            next_assay_at_secs: None,
            last_remediation_at_secs: self.prev_last_rem_at,
            remediation_generation: self.prev_rem_gen,
            remediation_attempts: self.prev_rem_attempts,
            ready_status: "False",
            ready_reason: "",
            ready_message: String::new(),
            has_wildcard_rbac: self.prev_has_wildcard_rbac,
            has_unversioned_crd: self.prev_has_unversioned_crd,
            snapshot_changed: None,
        }
    }
}

fn fnv1a_64_length_prefixed(parts: &[&[u8]]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0100_0000_01b3;
    for part in parts {
        for b in (part.len() as u64).to_le_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(prime);
        }
        for &b in *part {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(prime);
        }
    }
    hash
}

/// Builds a collision-free assay identifier bounded well under Kubernetes' 63-char
/// namespace/label limits using a length-prefixed hash of `(uid, ns, name)`,
/// `generation`, and monotonic `run_seq`.
#[must_use]
pub fn build_assay_id(
    cupel: &Cupel,
    ns: &str,
    name: &str,
    generation: i64,
    run_seq: u64,
) -> String {
    let uid = cupel.metadata.uid.as_deref().unwrap_or("");
    let hash = fnv1a_64_length_prefixed(&[uid.as_bytes(), ns.as_bytes(), name.as_bytes()]);
    let suffix = format!("-g{generation}-r{run_seq}");
    let max_hex = 49usize.saturating_sub(suffix.len()).clamp(8, 16);
    let full_hex = format!("{hash:016x}");
    format!("{}{suffix}", &full_hex[..max_hex])
}

fn next_schedule_deadline(now: u64, interval_secs: u64) -> Option<u64> {
    (interval_secs > 0).then(|| now.saturating_add(interval_secs))
}

fn periodic(now: u64, deadline: Option<u64>, interval_secs: u64) -> ReconcileOutcome {
    if interval_secs == 0 {
        return ReconcileOutcome::AwaitChange;
    }
    let wait_secs = deadline
        .map_or(interval_secs, |d| d.saturating_sub(now))
        .max(1);
    ReconcileOutcome::RequeueAfterSecs(wait_secs)
}

fn shadow_poll_interval_secs(spec: &CupelSpec) -> u64 {
    (spec.oracle_quiet_period_seconds / 2).clamp(1, 15)
}

fn time_from_secs(secs: u64) -> Time {
    let ts = i64::try_from(secs)
        .ok()
        .and_then(|s| Timestamp::from_second(s).ok())
        .unwrap_or(Timestamp::UNIX_EPOCH);
    Time(ts)
}

fn make_condition(
    kind: &str,
    status: &str,
    reason: &str,
    message: &str,
    observed_generation: Option<i64>,
    now_secs: u64,
    prev_conditions: &[CupelCondition],
) -> CupelCondition {
    let last_transition_time = prev_conditions
        .iter()
        .find(|c| c.type_ == kind && c.status == status && c.reason == reason)
        .map_or_else(
            || time_from_secs(now_secs),
            |c| c.last_transition_time.clone(),
        );
    CupelCondition {
        type_: kind.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        message: message.to_string(),
        observed_generation,
        last_transition_time,
    }
}

struct StatusBuilder<'a> {
    ctx: &'a ReconcileCtx<'a>,
    phase: CupelPhase,
    observed_generation: Option<i64>,
    assay_run_counter: u64,
    active_assay: Option<ActiveAssayStatus>,
    active_target_lock: Option<ActiveTargetLock>,
    snapshot_invalidation_count: u32,
    observed_field_managers: Vec<String>,
    observed_managers_target_uid: Option<String>,
    observed_managers_target_generation: Option<i64>,
    last_assay: Option<AssaySummary>,
    next_assay_at_secs: Option<u64>,
    last_remediation_at_secs: Option<u64>,
    remediation_generation: Option<i64>,
    remediation_attempts: u32,
    ready_status: &'a str,
    ready_reason: &'a str,
    ready_message: String,
    has_wildcard_rbac: bool,
    has_unversioned_crd: bool,
    snapshot_changed: Option<(u32, String)>,
}

impl<'a> StatusBuilder<'a> {
    fn observed_generation(mut self, observed_generation: Option<i64>) -> Self {
        self.observed_generation = observed_generation;
        self
    }

    fn run_seq(mut self, run_seq: u64) -> Self {
        self.assay_run_counter = run_seq;
        self
    }

    fn active_assay(mut self, active_assay: Option<ActiveAssayStatus>) -> Self {
        self.active_assay = active_assay;
        self
    }

    fn target_lock(mut self, lock: Option<ActiveTargetLock>) -> Self {
        self.active_target_lock = lock;
        self
    }

    fn snapshot_invalidations(mut self, count: u32) -> Self {
        self.snapshot_invalidation_count = count;
        self
    }

    fn observed_field_managers(mut self, managers: Vec<String>) -> Self {
        if managers.is_empty() {
            self.observed_field_managers = Vec::new();
            self.observed_managers_target_uid = None;
            self.observed_managers_target_generation = None;
        } else {
            self.observed_field_managers = managers;
            if let Some((uid, gen_n)) = &self.ctx.active_target_id {
                self.observed_managers_target_uid = Some(uid.clone());
                self.observed_managers_target_generation = Some(*gen_n);
            }
        }
        self
    }

    fn last_assay(mut self, last_assay: Option<AssaySummary>) -> Self {
        self.last_assay = last_assay;
        self
    }

    fn next_assay_at(mut self, deadline: Option<u64>) -> Self {
        self.next_assay_at_secs = deadline;
        self
    }

    fn last_remediation_at(mut self, ts: Option<u64>) -> Self {
        self.last_remediation_at_secs = ts;
        self
    }

    fn remediation_generation(mut self, gen_n: Option<i64>) -> Self {
        self.remediation_generation = gen_n;
        self
    }

    fn remediation_attempts(mut self, attempts: u32) -> Self {
        self.remediation_attempts = attempts;
        self
    }

    fn wildcard_rbac(mut self, has_wildcard_rbac: bool) -> Self {
        self.has_wildcard_rbac = has_wildcard_rbac;
        self
    }

    fn unversioned_crd(mut self, has_unversioned_crd: bool) -> Self {
        self.has_unversioned_crd = has_unversioned_crd;
        self
    }

    fn snapshot_changed(mut self, changed: Option<(u32, String)>) -> Self {
        self.snapshot_changed = changed;
        self
    }

    fn ready(mut self, status: &'a str, reason: &'a str, message: impl Into<String>) -> Self {
        self.ready_status = status;
        self.ready_reason = reason;
        self.ready_message = message.into();
        self
    }

    fn build(self) -> CupelStatus {
        let mut conditions = vec![make_condition(
            "Ready",
            self.ready_status,
            self.ready_reason,
            &self.ready_message,
            self.observed_generation,
            self.ctx.now,
            self.ctx.prev_conditions(),
        )];
        if self.has_wildcard_rbac || self.has_unversioned_crd {
            let (reason, msg) = match (self.has_wildcard_rbac, self.has_unversioned_crd) {
                (true, false) => (
                    "WildcardRbacSkipped",
                    "wildcard RBAC rules were skipped during discovery; configure explicit discovery GVRs",
                ),
                (false, true) => (
                    "UnversionedCustomResource",
                    "custom resource RBAC rules lacked served_versions and explicit GVR versions; configure explicit discovery GVRs",
                ),
                (true, true) => (
                    "WildcardRbacSkipped",
                    "wildcard RBAC and unversioned custom resource rules were skipped during discovery; configure explicit discovery GVRs",
                ),
                (false, false) => unreachable!(),
            };
            conditions.push(make_condition(
                "DiscoveryIncomplete",
                "True",
                reason,
                msg,
                self.observed_generation,
                self.ctx.now,
                self.ctx.prev_conditions(),
            ));
        }
        if let Some((count, msg)) = self.snapshot_changed {
            let reason = if count >= MAX_SNAPSHOT_INVALIDATIONS {
                "SnapshotInvalidationLimitReached"
            } else {
                "SnapshotInvalidated"
            };
            conditions.push(make_condition(
                "SnapshotChanged",
                "True",
                reason,
                &msg,
                self.observed_generation,
                self.ctx.now,
                self.ctx.prev_conditions(),
            ));
        }
        CupelStatus {
            observed_generation: self.observed_generation,
            phase: self.phase,
            assay_run_counter: self.assay_run_counter,
            active_assay: self.active_assay,
            active_target_lock: self.active_target_lock,
            snapshot_invalidation_count: self.snapshot_invalidation_count,
            observed_field_managers: self.observed_field_managers,
            observed_managers_target_uid: self.observed_managers_target_uid,
            observed_managers_target_generation: self.observed_managers_target_generation,
            discovery_has_wildcard_rbac: self.has_wildcard_rbac,
            discovery_has_unversioned_crd: self.has_unversioned_crd,
            last_assay: self.last_assay,
            next_assay_at_secs: self.next_assay_at_secs,
            last_remediation_at_secs: self.last_remediation_at_secs,
            remediation_generation: self.remediation_generation,
            remediation_attempts: self.remediation_attempts,
            conditions,
        }
    }
}

fn teardown_all_sandboxes(
    sandboxes: &mut impl SandboxBackend,
    ns: &str,
    name: &str,
) -> Result<(), PortError> {
    let active = sandboxes.active_sandboxes(ns, name);
    for sb in active {
        sandboxes.teardown_sandbox(&sb.assay_id)?;
    }
    Ok(())
}

fn teardown_stale_sandboxes(
    sandboxes: &mut impl SandboxBackend,
    ns: &str,
    name: &str,
    current_gen: i64,
) -> Result<(), PortError> {
    let active = sandboxes.active_sandboxes(ns, name);
    for sb in active {
        if sb.started_generation != current_gen {
            sandboxes.teardown_sandbox(&sb.assay_id)?;
        }
    }
    Ok(())
}

fn same_target_ref(a: &TargetRef, b: &TargetRef, default_ns: &str) -> bool {
    a.api_version == b.api_version
        && a.kind == b.kind
        && a.name == b.name
        && a.namespace.as_deref().unwrap_or(default_ns)
            == b.namespace.as_deref().unwrap_or(default_ns)
}

fn lock_matches_spec(lock: &ActiveTargetLock, ctx: &ReconcileCtx<'_>) -> bool {
    lock.target_namespace == ctx.target_ns
        && lock.pause_annotation == ctx.pause_annotation
        && same_target_ref(&lock.target_ref, &ctx.cupel.spec.target_ref, ctx.target_ns)
}

fn release_target_effects(
    cluster: &mut impl ClusterPort,
    owner_tag: &str,
    target_ns: &str,
    target_ref: &TargetRef,
    pause_annotation: &str,
    restart_token: &str,
) -> Result<(), PortError> {
    match cluster.target_workload_status(target_ns, target_ref) {
        Ok(st) => {
            if st.annotations.get(FENCED_BY_ANNOTATION).map(String::as_str) == Some(owner_tag) {
                cluster.unfence_and_restart_target(
                    target_ns,
                    target_ref,
                    pause_annotation,
                    Some(owner_tag),
                    restart_token,
                )?;
            }
            if st
                .annotations
                .get(CIRCUIT_BROKEN_ANNOTATION)
                .map(String::as_str)
                == Some("true")
                && st
                    .annotations
                    .get(CIRCUIT_BROKEN_BY_ANNOTATION)
                    .is_none_or(|o| o == owner_tag)
            {
                cluster.clear_circuit_breaker(
                    target_ns,
                    target_ref,
                    pause_annotation,
                    owner_tag,
                    restart_token,
                )?;
            }
            Ok(())
        }
        Err(PortError::NotFound(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

fn finalize_cupel(
    ctx: &ReconcileCtx<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    let token = format!("delete-{}", ctx.generation);

    if let Some(lock) = ctx.prev_target_lock {
        release_target_effects(
            cluster,
            &ctx.owner_tag,
            &lock.target_namespace,
            &lock.target_ref,
            &lock.pause_annotation,
            &token,
        )?;
    }
    if ctx.target_ns == ctx.ns
        && !ctx
            .prev_target_lock
            .is_some_and(|l| lock_matches_spec(l, ctx))
    {
        release_target_effects(
            cluster,
            &ctx.owner_tag,
            ctx.target_ns,
            &ctx.cupel.spec.target_ref,
            ctx.pause_annotation,
            &token,
        )?;
    }

    let mut remaining = ctx.cupel.metadata.finalizers.clone().unwrap_or_default();
    remaining.retain(|f| f != FINALIZER_NAME);
    cluster.patch_cupel_finalizers(ctx.ns, ctx.name, ctx.rv, remaining)?;
    Ok(ReconcileOutcome::AwaitChange)
}

fn handle_circuit_breaker(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Option<ReconcileOutcome>, PortError> {
    if target_st
        .annotations
        .get(CIRCUIT_BROKEN_ANNOTATION)
        .map(String::as_str)
        != Some("true")
    {
        return Ok(None);
    }

    let broken_by = target_st
        .annotations
        .get(CIRCUIT_BROKEN_BY_ANNOTATION)
        .map(String::as_str);
    let broken_gen = target_st
        .annotations
        .get(CIRCUIT_BROKEN_GEN_ANNOTATION)
        .and_then(|s| s.parse::<i64>().ok());

    let owned_by_self = broken_by.is_none_or(|o| o == ctx.owner_tag);
    let can_rearm = owned_by_self
        && (ctx.cupel.spec.mode == AssayMode::Audit
            || broken_gen.is_some_and(|g| ctx.generation > g));

    if can_rearm {
        cluster.clear_circuit_breaker(
            ctx.target_ns,
            &ctx.cupel.spec.target_ref,
            ctx.pause_annotation,
            &ctx.owner_tag,
            &format!("rearm-g{}", ctx.generation),
        )?;
        let status = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .last_remediation_at(Some(ctx.now))
            .remediation_generation(None)
            .remediation_attempts(0)
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .wildcard_rbac(false)
            .unversioned_crd(false)
            .ready(
                "False",
                "CircuitBreakerRearmed",
                "cleared circuit-breaker latch after generation or mode change; waiting for target settle",
            )
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        return Ok(Some(ReconcileOutcome::RequeueAfterSecs(
            ctx.cupel.spec.prod_quiet_period_seconds.max(1),
        )));
    }

    let summary_id = build_assay_id(
        ctx.cupel,
        ctx.ns,
        ctx.name,
        ctx.generation,
        ctx.prev_counter,
    );
    let summary = ctx.last_assay().unwrap_or_else(|| {
        AssaySummary::new(
            summary_id,
            ctx.generation,
            AssayVerdict::Oscillating,
            Some(DriftClass::WriteWarOrHotLoop),
            Some(RemediationActionKind::CircuitBreak),
            Vec::new(),
            Some("target circuit-broken due to write war".into()),
        )
    });
    let status = ctx
        .status(CupelPhase::CircuitBroken)
        .observed_generation(Some(ctx.generation))
        .last_assay(Some(summary))
        .target_lock(owned_by_self.then(|| ctx.current_target_lock()))
        .snapshot_invalidations(0)
        .observed_field_managers(Vec::new())
        .last_remediation_at(None)
        .ready(
            "False",
            "CircuitBroken",
            "target scaled to 0 after write war",
        )
        .build();
    cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    Ok(Some(ReconcileOutcome::AwaitChange))
}

fn abort_fence_scrub(
    ctx: &ReconcileCtx<'_>,
    restart_token: &str,
    summary_detail: String,
    ready_msg: String,
    next_attempts: u32,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    cluster.unfence_and_restart_target(
        ctx.target_ns,
        &ctx.cupel.spec.target_ref,
        ctx.pause_annotation,
        Some(&ctx.owner_tag),
        restart_token,
    )?;
    let deadline = next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
    let updated_assay = ctx.last_assay().map(|mut summary| {
        summary.message = Some(summary_detail);
        summary
    });
    let status = ctx
        .status(CupelPhase::Diverged)
        .observed_generation(Some(ctx.generation))
        .last_assay(updated_assay)
        .target_lock(None)
        .snapshot_invalidations(0)
        .observed_field_managers(Vec::new())
        .next_assay_at(deadline)
        .last_remediation_at(Some(ctx.now))
        .remediation_generation(Some(ctx.generation))
        .remediation_attempts(next_attempts)
        .ready("False", "ScrubAbandoned", ready_msg)
        .build();
    cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    Ok(periodic(
        ctx.now,
        deadline,
        ctx.cupel.spec.schedule_interval_seconds,
    ))
}

fn drive_active_fence(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Option<ReconcileOutcome>, PortError> {
    if target_st
        .annotations
        .get(FENCED_BY_ANNOTATION)
        .map(String::as_str)
        != Some(ctx.owner_tag.as_str())
    {
        return Ok(None);
    }

    let parsed_plan = target_st
        .annotations
        .get(FENCE_PLAN_ANNOTATION)
        .and_then(|raw| serde_json::from_str::<PersistedFencePlan>(raw).ok());

    let plan_obsolete = ctx.cupel.spec.mode != AssayMode::Remediate
        || parsed_plan
            .as_ref()
            .and_then(|p| p.generation)
            .is_some_and(|g| g != ctx.generation);
    if plan_obsolete {
        cluster.unfence_and_restart_target(
            ctx.target_ns,
            &ctx.cupel.spec.target_ref,
            ctx.pause_annotation,
            Some(&ctx.owner_tag),
            &format!("cancel-g{}", ctx.generation),
        )?;
        let (rem_gen, rem_attempts) = if ctx.prev_rem_gen == Some(ctx.generation) {
            (Some(ctx.generation), ctx.prev_rem_attempts)
        } else {
            (None, 0)
        };
        let status = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .last_remediation_at(Some(ctx.now))
            .remediation_generation(rem_gen)
            .remediation_attempts(rem_attempts)
            .ready(
                "False",
                "FenceCancelled",
                "cancelled obsolete fence after Cupel generation or mode change; waiting for target settle",
            )
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
        return Ok(Some(ReconcileOutcome::RequeueAfterSecs(
            ctx.cupel.spec.prod_quiet_period_seconds.max(1),
        )));
    }

    let attempts_for_gen = if ctx.prev_rem_gen == Some(ctx.generation) {
        ctx.prev_rem_attempts
    } else {
        0
    };
    let next_attempts = attempts_for_gen.saturating_add(1);

    if !target_st.are_pods_terminated() {
        let drain_timed_out = parsed_plan
            .as_ref()
            .and_then(|p| p.fenced_at_secs)
            .is_some_and(|t0| ctx.now.saturating_sub(t0) >= MAX_FENCE_DRAIN_WAIT_SECS);
        if drain_timed_out {
            return abort_fence_scrub(
                ctx,
                &format!("drain-timeout-g{}-r{}", ctx.generation, ctx.prev_counter),
                "aborted scrub plan after pod termination drain timeout".into(),
                "timed out waiting for fenced target pods to terminate; unfenced target and scheduled fresh assessment".into(),
                next_attempts,
                cluster,
                sandboxes,
            )
            .map(Some);
        }
        let status = ctx
            .status(CupelPhase::Remediating)
            .target_lock(Some(ctx.current_target_lock()))
            .ready(
                "False",
                "WaitingTargetFenceDrain",
                "waiting for fenced target Deployment pods to terminate",
            )
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        return Ok(Some(ReconcileOutcome::RequeueAfterSecs(2)));
    }

    if let Some(plan) = parsed_plan
        && !plan.scrub_completed
    {
        for action in plan.actions {
            let step_result = match action {
                PersistedScrubAction::DeleteObject { key, preconditions } => cluster.delete_object(
                    ctx.target_ns,
                    &ctx.cupel.spec.target_ref,
                    &key,
                    &preconditions,
                ),
                PersistedScrubAction::StripStatus {
                    key,
                    rules,
                    preconditions,
                } => cluster.strip_object_status(
                    ctx.target_ns,
                    &ctx.cupel.spec.target_ref,
                    &key,
                    &rules,
                    &preconditions,
                ),
            };
            match step_result {
                Ok(()) => {}
                Err(
                    PortError::Forbidden(msg) | PortError::Conflict(msg) | PortError::Invalid(msg),
                ) => {
                    return abort_fence_scrub(
                        ctx,
                        &format!("abort-g{}-r{}", ctx.generation, ctx.prev_counter),
                        format!("aborted scrub plan and restored target: {msg}"),
                        format!(
                            "scrub aborted ({msg}); unfenced target and scheduled fresh assessment"
                        ),
                        next_attempts,
                        cluster,
                        sandboxes,
                    )
                    .map(Some);
                }
                Err(other) => return Err(other),
            }
        }
        cluster.mark_target_scrub_completed(
            ctx.target_ns,
            &ctx.cupel.spec.target_ref,
            Some(&ctx.owner_tag),
        )?;
    }

    cluster.unfence_and_restart_target(
        ctx.target_ns,
        &ctx.cupel.spec.target_ref,
        ctx.pause_annotation,
        Some(&ctx.owner_tag),
        &format!("resume-g{}-r{}", ctx.generation, ctx.prev_counter),
    )?;
    let next_status = ctx
        .status(CupelPhase::Remediating)
        .target_lock(None)
        .snapshot_invalidations(0)
        .observed_field_managers(Vec::new())
        .last_remediation_at(Some(ctx.now))
        .remediation_generation(Some(ctx.generation))
        .remediation_attempts(next_attempts)
        .ready(
            "False",
            "WaitingPostRemediationSettle",
            "unfenced target workload; waiting for rollout and post-remediation quiet window",
        )
        .build();
    cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, next_status)?;
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    Ok(Some(ReconcileOutcome::RequeueAfterSecs(
        ctx.cupel.spec.prod_quiet_period_seconds.max(1),
    )))
}

fn has_ready_reason(st: &CupelStatus, reasons: &[&str]) -> bool {
    st.conditions
        .iter()
        .any(|c| c.type_ == "Ready" && reasons.contains(&c.reason.as_str()))
}

fn is_settled_for_generation(st: &CupelStatus, spec: &CupelSpec, generation: i64) -> bool {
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
                || has_ready_reason(
                    st,
                    &[
                        "InvalidSpec",
                        "TargetNotFound",
                        "UnauthorizedDiscoveryPolicy",
                        "DiscoveryIncomplete",
                        "MaxScrubOpsExceeded",
                        "ScrubUnauthorizedByTargetRbac",
                        "ScrubAbandoned",
                        "SnapshotInvalidationLimitReached",
                    ],
                )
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

fn target_not_found_outcome(
    ctx: &ReconcileCtx<'_>,
    msg: &str,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    let deadline = next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
    let status = ctx
        .status(CupelPhase::Inconclusive)
        .observed_generation(Some(ctx.generation))
        .last_assay(None)
        .target_lock(None)
        .snapshot_invalidations(0)
        .observed_field_managers(Vec::new())
        .next_assay_at(deadline)
        .last_remediation_at(None)
        .remediation_generation(None)
        .remediation_attempts(0)
        .wildcard_rbac(false)
        .unversioned_crd(false)
        .ready(
            "False",
            "TargetNotFound",
            format!("target workload not found: {msg}"),
        )
        .build();
    cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
    Ok(periodic(
        ctx.now,
        deadline,
        ctx.cupel.spec.schedule_interval_seconds,
    ))
}

fn inspect_and_discover(
    ctx: &ReconcileCtx<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Result<(ControllerTargetInfo, DiscoveredFootprint), ReconcileOutcome>, PortError> {
    let target_info = match cluster.inspect_target(ctx.target_ns, &ctx.cupel.spec.target_ref) {
        Ok(info) => info,
        Err(PortError::NotFound(msg)) => {
            return Ok(Err(target_not_found_outcome(
                ctx, &msg, cluster, sandboxes,
            )?));
        }
        Err(err) => return Err(err),
    };
    if let Err(errs) = validate_discovery_rbac(&target_info, &ctx.cupel.spec, ctx.ns) {
        let status = ctx
            .status(CupelPhase::Inconclusive)
            .observed_generation(Some(ctx.generation))
            .last_assay(None)
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .last_remediation_at(None)
            .remediation_generation(None)
            .remediation_attempts(0)
            .wildcard_rbac(false)
            .unversioned_crd(false)
            .ready("False", "UnauthorizedDiscoveryPolicy", errs.join("; "))
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
        return Ok(Err(ReconcileOutcome::AwaitChange));
    }

    let footprint = discover_footprint(&target_info, &ctx.cupel.spec);
    if footprint.input_gvrs.is_empty()
        && footprint.output_gvrs.is_empty()
        && footprint.status_output_gvrs.is_empty()
        && ctx.cupel.spec.status_strip.is_empty()
    {
        let status = ctx
            .status(CupelPhase::Inconclusive)
            .observed_generation(Some(ctx.generation))
            .last_assay(None)
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .last_remediation_at(None)
            .remediation_generation(None)
            .remediation_attempts(0)
            .wildcard_rbac(footprint.has_wildcard_rbac)
            .unversioned_crd(footprint.has_unversioned_custom_resources)
            .ready(
                "False",
                "DiscoveryIncomplete",
                "discovered empty operator footprint; configure explicit discovery GVRs or statusStrip",
            )
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
        return Ok(Err(ReconcileOutcome::AwaitChange));
    }

    Ok(Ok((target_info, footprint)))
}

struct TerminalAssayOutcome<'a> {
    assay_id: String,
    run_seq: u64,
    verdict: AssayVerdict,
    reason: &'a str,
    message: String,
    drift_class: Option<DriftClass>,
    has_wildcard_rbac: bool,
    has_unversioned_crd: bool,
}

fn finish_timeout_or_failure(
    ctx: &ReconcileCtx<'_>,
    outcome: TerminalAssayOutcome<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let deadline = next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
    let phase = match outcome.verdict {
        AssayVerdict::ShadowTimedOut => CupelPhase::Diverged,
        _ => CupelPhase::Inconclusive,
    };
    let summary = AssaySummary::new(
        outcome.assay_id,
        ctx.generation,
        outcome.verdict,
        outcome.drift_class,
        Some(RemediationActionKind::None),
        Vec::new(),
        Some(outcome.message.clone()),
    );
    let status = ctx
        .status(phase)
        .observed_generation(Some(ctx.generation))
        .run_seq(outcome.run_seq)
        .snapshot_invalidations(0)
        .observed_field_managers(Vec::new())
        .last_assay(Some(summary))
        .next_assay_at(deadline)
        .last_remediation_at(None)
        .wildcard_rbac(outcome.has_wildcard_rbac)
        .unversioned_crd(outcome.has_unversioned_crd)
        .ready("False", outcome.reason, &outcome.message)
        .build();
    cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    Ok(periodic(
        ctx.now,
        deadline,
        ctx.cupel.spec.schedule_interval_seconds,
    ))
}

struct QuiescentAssayData<'a> {
    assay_id: String,
    run_seq: u64,
    prod: &'a ClusterSnapshot,
    shadow_snap: &'a ClusterSnapshot,
    seed: &'a SanitizedSeed,
    target_info: &'a ControllerTargetInfo,
    footprint: &'a DiscoveredFootprint,
    observed_managers: Vec<String>,
    shadow_changed_paths: &'a BTreeMap<ObjectKey, BTreeSet<Vec<FieldPathSegment>>>,
}

fn find_unauthorized_scrub_step(
    steps: &[RemediationStep],
    target_info: &ControllerTargetInfo,
) -> Option<String> {
    for step in steps {
        match step {
            RemediationStep::ScrubOrphanedObject { key, .. } => {
                if !target_info.allows_gvr(
                    &key.gvr,
                    key.namespace.as_deref(),
                    &["delete", "deletecollection"],
                    None,
                ) {
                    return Some(format!("target ServiceAccount cannot delete {key}"));
                }
            }
            RemediationStep::ScrubStaleStatus { key, .. } => {
                let allowed = target_info.allows_gvr(
                    &key.gvr,
                    key.namespace.as_deref(),
                    &["update", "patch"],
                    Some("status"),
                ) || target_info.allows_gvr(
                    &key.gvr,
                    key.namespace.as_deref(),
                    &["update", "patch"],
                    None,
                );
                if !allowed {
                    return Some(format!(
                        "target ServiceAccount cannot update/patch status on {key}"
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

fn finish_quiescent_assay(
    ctx: &ReconcileCtx<'_>,
    data: QuiescentAssayData<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let divergences = diff_observables_with_shadow_writes(
        data.prod,
        data.shadow_snap,
        data.seed,
        data.footprint,
        &ctx.cupel.spec,
        data.shadow_changed_paths,
    );
    if divergences.is_empty() {
        let deadline = next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
        let summary = AssaySummary::new(
            data.assay_id,
            ctx.generation,
            AssayVerdict::Pass,
            None,
            Some(RemediationActionKind::None),
            Vec::new(),
            Some("prod matches clean-start shadow observable".into()),
        );
        let status = ctx
            .status(CupelPhase::Converged)
            .observed_generation(Some(ctx.generation))
            .run_seq(data.run_seq)
            .snapshot_invalidations(0)
            .observed_field_managers(data.observed_managers)
            .last_assay(Some(summary))
            .next_assay_at(deadline)
            .last_remediation_at(None)
            .remediation_generation(None)
            .remediation_attempts(0)
            .wildcard_rbac(data.footprint.has_wildcard_rbac)
            .unversioned_crd(data.footprint.has_unversioned_custom_resources)
            .ready(
                "True",
                "Converged",
                "prod matches clean-start shadow observable",
            )
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
        return Ok(periodic(
            ctx.now,
            deadline,
            ctx.cupel.spec.schedule_interval_seconds,
        ));
    }

    let plan = plan_divergence_remediation(&divergences, data.seed, data.prod, &ctx.cupel.spec);
    let attempts_for_gen = if ctx.prev_rem_gen == Some(ctx.generation) {
        ctx.prev_rem_attempts
    } else {
        0
    };
    let exhausted = !plan.executable_steps.is_empty()
        && attempts_for_gen >= ctx.cupel.spec.remediation.max_remediation_attempts;
    let scrub_ops = plan
        .executable_steps
        .iter()
        .filter(|step| {
            matches!(
                step,
                RemediationStep::ScrubOrphanedObject { .. }
                    | RemediationStep::ScrubStaleStatus { .. }
            )
        })
        .count();
    let exceeds_cap = scrub_ops > ctx.cupel.spec.remediation.max_scrub_ops;
    let unauthorized_scrub = find_unauthorized_scrub_step(&plan.executable_steps, data.target_info);

    if plan.executable_steps.is_empty() || exhausted || exceeds_cap || unauthorized_scrub.is_some()
    {
        let deadline = next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
        let (reason, message, rem_gen, rem_attempts) = if exceeds_cap {
            (
                "MaxScrubOpsExceeded",
                format!(
                    "planned {scrub_ops} scrub operations exceeds remediation.maxScrubOps ({})",
                    ctx.cupel.spec.remediation.max_scrub_ops
                ),
                Some(ctx.generation),
                attempts_for_gen,
            )
        } else if let Some(detail) = unauthorized_scrub {
            (
                "ScrubUnauthorizedByTargetRbac",
                format!("{detail}; reporting divergence without fencing"),
                Some(ctx.generation),
                attempts_for_gen,
            )
        } else if exhausted {
            (
                "RemediationExhausted",
                "divergence persisted after reaching maxRemediationAttempts; backing off".into(),
                Some(ctx.generation),
                attempts_for_gen,
            )
        } else {
            (
                "Diverged",
                "clean-start oracle diverged from prod".into(),
                None,
                0,
            )
        };
        let summary = AssaySummary::new(
            data.assay_id,
            ctx.generation,
            AssayVerdict::Diverged,
            plan.drift_class,
            Some(plan.recommended_action),
            divergences,
            Some(message.clone()),
        );
        let status = ctx
            .status(CupelPhase::Diverged)
            .observed_generation(Some(ctx.generation))
            .run_seq(data.run_seq)
            .snapshot_invalidations(0)
            .observed_field_managers(data.observed_managers)
            .last_assay(Some(summary))
            .next_assay_at(deadline)
            .last_remediation_at(None)
            .remediation_generation(rem_gen)
            .remediation_attempts(rem_attempts)
            .wildcard_rbac(data.footprint.has_wildcard_rbac)
            .unversioned_crd(data.footprint.has_unversioned_custom_resources)
            .ready("False", reason, &message)
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
        return Ok(periodic(
            ctx.now,
            deadline,
            ctx.cupel.spec.schedule_interval_seconds,
        ));
    }

    let fence_pause = plan.executable_steps.iter().find_map(|step| match step {
        RemediationStep::FenceTarget { pause_annotation } => Some(pause_annotation.clone()),
        _ => None,
    });
    if let Some(pause_annotation) = fence_pause {
        let scrub_actions: Vec<PersistedScrubAction> = plan
            .executable_steps
            .iter()
            .filter_map(|step| match step {
                RemediationStep::ScrubOrphanedObject { key, preconditions } => {
                    Some(PersistedScrubAction::DeleteObject {
                        key: key.clone(),
                        preconditions: preconditions.clone(),
                    })
                }
                RemediationStep::ScrubStaleStatus {
                    key,
                    rules,
                    preconditions,
                } => Some(PersistedScrubAction::StripStatus {
                    key: key.clone(),
                    rules: rules.clone(),
                    preconditions: preconditions.clone(),
                }),
                _ => None,
            })
            .collect();
        let fence_plan_json = serde_json::to_string(&PersistedFencePlan {
            scrub_completed: scrub_actions.is_empty(),
            actions: scrub_actions,
            generation: Some(ctx.generation),
            fenced_at_secs: Some(ctx.now),
        })
        .ok();
        let summary = AssaySummary::new(
            data.assay_id,
            ctx.generation,
            AssayVerdict::Diverged,
            plan.drift_class,
            Some(plan.recommended_action),
            divergences,
            Some("fencing target workload before scrubbing divergent state".into()),
        );
        let status = ctx
            .status(CupelPhase::Remediating)
            .run_seq(data.run_seq)
            .snapshot_invalidations(0)
            .observed_field_managers(data.observed_managers)
            .last_assay(Some(summary.clone()))
            .target_lock(Some(ctx.current_target_lock()))
            .last_remediation_at(None)
            .remediation_generation(Some(ctx.generation))
            .remediation_attempts(attempts_for_gen)
            .wildcard_rbac(data.footprint.has_wildcard_rbac)
            .unversioned_crd(data.footprint.has_unversioned_custom_resources)
            .ready(
                "False",
                "FencingTarget",
                "fencing target workload before scrubbing divergent state",
            )
            .build();
        let updated = cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        match cluster.apply_target_fence(
            ctx.target_ns,
            &ctx.cupel.spec.target_ref,
            &pause_annotation,
            Some(&ctx.owner_tag),
            fence_plan_json.as_deref(),
        ) {
            Ok(()) => {
                teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
                return Ok(ReconcileOutcome::RequeueImmediate);
            }
            Err(PortError::Conflict(msg)) => {
                teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
                let wait_status = ctx
                    .status(CupelPhase::WaitingProdQuiescent)
                    .run_seq(data.run_seq)
                    .last_assay(Some(summary))
                    .target_lock(None)
                    .snapshot_invalidations(0)
                    .observed_field_managers(Vec::new())
                    .last_remediation_at(None)
                    .wildcard_rbac(data.footprint.has_wildcard_rbac)
                    .unversioned_crd(data.footprint.has_unversioned_custom_resources)
                    .ready(
                        "False",
                        "WaitingSiblingTargetControl",
                        format!(
                            "target workload control held concurrently ({msg}); waiting for release before reassessing"
                        ),
                    )
                    .build();
                cluster.update_cupel_status(
                    ctx.ns,
                    ctx.name,
                    updated.metadata.resource_version.as_deref(),
                    wait_status,
                )?;
                return Ok(ReconcileOutcome::RequeueAfterSecs(
                    ctx.cupel.spec.prod_quiet_period_seconds.max(1),
                ));
            }
            Err(err) => return Err(err),
        }
    }

    for step in &plan.executable_steps {
        if let RemediationStep::BounceTargetPods = step {
            cluster.bounce_target_pods(
                ctx.target_ns,
                &ctx.cupel.spec.target_ref,
                &data.assay_id,
            )?;
        }
    }

    let next_attempts = attempts_for_gen.saturating_add(1);
    let summary = AssaySummary::new(
        data.assay_id,
        ctx.generation,
        AssayVerdict::Diverged,
        plan.drift_class,
        Some(plan.recommended_action),
        divergences,
        Some("remediated divergence; preparing verification assay".into()),
    );
    let status = ctx
        .status(CupelPhase::Remediating)
        .run_seq(data.run_seq)
        .snapshot_invalidations(0)
        .observed_field_managers(data.observed_managers)
        .last_assay(Some(summary))
        .target_lock(None)
        .last_remediation_at(Some(ctx.now))
        .remediation_generation(Some(ctx.generation))
        .remediation_attempts(next_attempts)
        .wildcard_rbac(data.footprint.has_wildcard_rbac)
        .unversioned_crd(data.footprint.has_unversioned_custom_resources)
        .ready(
            "False",
            "WaitingPostRemediationSettle",
            "bounced target pods; waiting for rollout and post-remediation quiet window",
        )
        .build();
    cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    Ok(ReconcileOutcome::RequeueAfterSecs(
        ctx.cupel.spec.prod_quiet_period_seconds.max(1),
    ))
}

fn invalidate_active_sandbox(
    ctx: &ReconcileCtx<'_>,
    assay_id: &str,
    run_seq: u64,
    detail: &str,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    sandboxes.teardown_sandbox(assay_id)?;
    let count = ctx.prev_snapshot_invalidations.saturating_add(1);
    if count >= MAX_SNAPSHOT_INVALIDATIONS {
        let deadline = next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
        let summary = AssaySummary::new(
            assay_id.to_string(),
            ctx.generation,
            AssayVerdict::Inconclusive,
            None,
            Some(RemediationActionKind::None),
            Vec::new(),
            Some(format!(
                "aborted assay after {count} consecutive snapshot invalidations: {detail}"
            )),
        );
        let status = ctx
            .status(CupelPhase::Inconclusive)
            .observed_generation(Some(ctx.generation))
            .run_seq(run_seq)
            .last_assay(Some(summary))
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .snapshot_changed(Some((count, detail.to_string())))
            .next_assay_at(deadline)
            .last_remediation_at(None)
            .ready("False", "SnapshotInvalidationLimitReached", detail)
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        return Ok(periodic(
            ctx.now,
            deadline,
            ctx.cupel.spec.schedule_interval_seconds,
        ));
    }

    let status = ctx
        .status(CupelPhase::WaitingProdQuiescent)
        .run_seq(run_seq)
        .snapshot_invalidations(count)
        .observed_field_managers(Vec::new())
        .snapshot_changed(Some((count, detail.to_string())))
        .ready("False", "SnapshotChanged", detail)
        .build();
    cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
    Ok(ReconcileOutcome::RequeueImmediate)
}

struct QuiescentShadowCtx<'a, 's> {
    ctx: &'a ReconcileCtx<'a>,
    assay_id: String,
    run_seq: u64,
    prod: ClusterSnapshot,
    shadow_snap: ClusterSnapshot,
    boot_seed: &'s SanitizedSeed,
    baseline_seed: &'s SanitizedSeed,
    target_info: ControllerTargetInfo,
    footprint: DiscoveredFootprint,
}

fn handle_quiescent_shadow(
    q: QuiescentShadowCtx<'_, '_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let QuiescentShadowCtx {
        ctx,
        assay_id,
        run_seq,
        prod,
        shadow_snap,
        boot_seed,
        baseline_seed,
        target_info,
        footprint,
    } = q;

    let evidence = observe_shadow_writes(boot_seed, &shadow_snap, &footprint);
    let learned = evidence.confirmed_managers();
    let has_new_confirmed = learned
        .iter()
        .any(|mgr| !footprint.confirmed_field_managers.contains(mgr));
    let mut effective_footprint = footprint;
    effective_footprint.add_confirmed_managers(&learned);

    if has_new_confirmed {
        let refined_seed =
            sanitize_snapshot(&prod, &effective_footprint, &ctx.cupel.spec, ctx.target_ns);
        if &refined_seed != baseline_seed {
            teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
            let confirmed_list: Vec<String> = effective_footprint
                .confirmed_field_managers
                .iter()
                .cloned()
                .collect();
            let status = ctx
                .status(CupelPhase::WaitingProdQuiescent)
                .run_seq(run_seq)
                .snapshot_invalidations(ctx.prev_snapshot_invalidations)
                .observed_field_managers(confirmed_list)
                .wildcard_rbac(effective_footprint.has_wildcard_rbac)
                .unversioned_crd(effective_footprint.has_unversioned_custom_resources)
                .ready(
                    "False",
                    "RefiningFieldManagers",
                    "confirmed shadow field managers; re-sanitizing inputs and re-running oracle",
                )
                .build();
            cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
            return Ok(ReconcileOutcome::RequeueImmediate);
        }
    }

    let observed_managers: Vec<String> = learned.into_iter().collect();
    finish_quiescent_assay(
        ctx,
        QuiescentAssayData {
            assay_id,
            run_seq,
            prod: &prod,
            shadow_snap: &shadow_snap,
            seed: boot_seed,
            target_info: &target_info,
            footprint: &effective_footprint,
            observed_managers,
            shadow_changed_paths: &evidence.changed_comanaged_paths,
        },
        cluster,
        sandboxes,
    )
}

fn poll_active_assay(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Option<ReconcileOutcome>, PortError> {
    let Some(mut active) = ctx.prev_active_assay.cloned() else {
        return Ok(None);
    };
    if active.started_generation != ctx.generation {
        return Ok(None);
    }
    let Some(live_sb) = sandboxes
        .active_sandboxes(ctx.ns, ctx.name)
        .into_iter()
        .find(|sb| sb.assay_id == active.assay_id)
    else {
        return Ok(None);
    };
    let run_seq = active
        .run_seq
        .max(live_sb.run_seq)
        .max(ctx.prev_counter)
        .max(1);
    active.run_seq = run_seq;

    let target_valid = target_st.uid == active.target_uid
        && target_st.generation == active.target_generation
        && target_st.is_rollout_complete()
        && !target_st.annotations.contains_key(ctx.pause_annotation);

    match sandboxes.poll_sandbox(&active.assay_id)? {
        ShadowPollStatus::Settling { .. } => {
            if !target_valid {
                return invalidate_active_sandbox(
                    ctx,
                    &active.assay_id,
                    run_seq,
                    "target workload UID, generation, or rollout state changed during shadow run",
                    cluster,
                    sandboxes,
                )
                .map(Some);
            }
            if ctx.prev_status.map(|s| s.phase) != Some(CupelPhase::RunningShadow) {
                let status = ctx
                    .status(CupelPhase::RunningShadow)
                    .run_seq(run_seq)
                    .active_assay(Some(active))
                    .ready(
                        "False",
                        "RunningShadow",
                        "scratch shadow controller is settling",
                    )
                    .build();
                cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
            }
            Ok(Some(ReconcileOutcome::RequeueAfterSecs(
                shadow_poll_interval_secs(&ctx.cupel.spec),
            )))
        }
        ShadowPollStatus::TimedOut { elapsed_secs } => finish_timeout_or_failure(
            ctx,
            TerminalAssayOutcome {
                assay_id: active.assay_id,
                run_seq,
                verdict: AssayVerdict::ShadowTimedOut,
                reason: "ShadowTimedOut",
                message: format!("shadow controller failed to settle within {elapsed_secs}s"),
                drift_class: Some(DriftClass::WriteWarOrHotLoop),
                has_wildcard_rbac: ctx.prev_has_wildcard_rbac,
                has_unversioned_crd: ctx.prev_has_unversioned_crd,
            },
            cluster,
            sandboxes,
        )
        .map(Some),
        ShadowPollStatus::Failed { reason } => finish_timeout_or_failure(
            ctx,
            TerminalAssayOutcome {
                assay_id: active.assay_id,
                run_seq,
                verdict: AssayVerdict::SandboxFailed,
                reason: "SandboxFailed",
                message: reason,
                drift_class: None,
                has_wildcard_rbac: ctx.prev_has_wildcard_rbac,
                has_unversioned_crd: ctx.prev_has_unversioned_crd,
            },
            cluster,
            sandboxes,
        )
        .map(Some),
        ShadowPollStatus::Quiescent(shadow_snap) => {
            if !target_valid {
                return invalidate_active_sandbox(
                    ctx,
                    &active.assay_id,
                    run_seq,
                    "target workload UID, generation, or rollout state changed during shadow run",
                    cluster,
                    sandboxes,
                )
                .map(Some);
            }
            let (target_info, mut footprint) = match inspect_and_discover(ctx, cluster, sandboxes)?
            {
                Ok(pair) => pair,
                Err(early) => return Ok(Some(early)),
            };
            footprint.add_confirmed_managers(&active.confirmed_field_managers);
            let prod = cluster.snapshot_cluster(&footprint, ctx.target_ns)?;
            let current_seed = sanitize_snapshot(&prod, &footprint, &ctx.cupel.spec, ctx.target_ns);
            if current_seed.digest() != active.snapshot_digest {
                return invalidate_active_sandbox(
                    ctx,
                    &active.assay_id,
                    run_seq,
                    "sanitized production inputs changed during shadow run",
                    cluster,
                    sandboxes,
                )
                .map(Some);
            }
            let boot_seed_arc = sandboxes.boot_seed(&active.assay_id);
            let boot_seed = boot_seed_arc.as_deref().unwrap_or(&current_seed);
            handle_quiescent_shadow(
                QuiescentShadowCtx {
                    ctx,
                    assay_id: active.assay_id,
                    run_seq,
                    prod,
                    shadow_snap,
                    boot_seed,
                    baseline_seed: &current_seed,
                    target_info,
                    footprint,
                },
                cluster,
                sandboxes,
            )
            .map(Some)
        }
    }
}

fn handle_oscillation(
    ctx: &ReconcileCtx<'_>,
    verdict: QuiescenceVerdict,
    has_wildcard_rbac: bool,
    has_unversioned_crd: bool,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let assay_id = build_assay_id(
        ctx.cupel,
        ctx.ns,
        ctx.name,
        ctx.generation,
        ctx.prev_counter,
    );
    match verdict {
        QuiescenceVerdict::SingleControllerHotLoop {
            key, rv_changes, ..
        } => {
            let deadline =
                next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
            let msg = format!(
                "single-controller churn ({rv_changes} writes without generation advance); reporting only"
            );
            let summary = AssaySummary::new(
                assay_id,
                ctx.generation,
                AssayVerdict::Oscillating,
                Some(DriftClass::WriteWarOrHotLoop),
                Some(RemediationActionKind::None),
                vec![ResourceDivergence {
                    key,
                    kind: cupeler_types::DivergenceKind::StatusMismatch,
                    detail: format!(
                        "observed {rv_changes} target writes without generation advance"
                    ),
                    mismatched_status_rules: Vec::new(),
                }],
                Some(msg.clone()),
            );
            let status = ctx
                .status(CupelPhase::Oscillating)
                .observed_generation(Some(ctx.generation))
                .snapshot_invalidations(0)
                .observed_field_managers(Vec::new())
                .last_assay(Some(summary))
                .next_assay_at(deadline)
                .last_remediation_at(None)
                .wildcard_rbac(has_wildcard_rbac)
                .unversioned_crd(has_unversioned_crd)
                .ready("False", "SingleControllerHotLoop", &msg)
                .build();
            cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
            teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
            Ok(periodic(
                ctx.now,
                deadline,
                ctx.cupel.spec.schedule_interval_seconds,
            ))
        }
        QuiescenceVerdict::TwoControllerWriteWar {
            key, rv_changes, ..
        } => {
            let plan = plan_oscillation_remediation(&ctx.cupel.spec);
            let breaker_pause = plan.executable_steps.iter().find_map(|step| match step {
                RemediationStep::CircuitBreakScaleZero { pause_annotation } => {
                    Some(pause_annotation.as_str())
                }
                _ => None,
            });

            if let Some(pause_annotation) = breaker_pause {
                let summary = AssaySummary::new(
                    assay_id,
                    ctx.generation,
                    AssayVerdict::Oscillating,
                    plan.drift_class,
                    Some(plan.recommended_action),
                    Vec::new(),
                    Some("target circuit-broken due to multi-controller write war".into()),
                );
                let target_lock = ctx.current_target_lock();
                let mut next_rv = ctx.cupel.metadata.resource_version.clone();
                if ctx.prev_target_lock != Some(&target_lock)
                    || ctx.prev_status.map(|s| s.phase) != Some(CupelPhase::Remediating)
                {
                    let pre_status = ctx
                        .status(CupelPhase::Remediating)
                        .last_assay(Some(summary.clone()))
                        .target_lock(Some(target_lock.clone()))
                        .snapshot_invalidations(0)
                        .observed_field_managers(Vec::new())
                        .last_remediation_at(None)
                        .wildcard_rbac(has_wildcard_rbac)
                        .unversioned_crd(has_unversioned_crd)
                        .ready(
                            "False",
                            "CircuitBreakingTarget",
                            "persisting target lock before applying circuit-breaker latch",
                        )
                        .build();
                    let updated =
                        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, pre_status)?;
                    next_rv = updated.metadata.resource_version;
                }

                match cluster.circuit_break_target(
                    ctx.target_ns,
                    &ctx.cupel.spec.target_ref,
                    pause_annotation,
                    &ctx.owner_tag,
                    ctx.generation,
                    ctx.cupel.spec.remediation.allow_scale_to_zero_circuit_break,
                ) {
                    Ok(()) => {}
                    Err(PortError::Conflict(msg)) => {
                        teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
                        let wait_status = ctx
                            .status(CupelPhase::WaitingProdQuiescent)
                            .last_assay(Some(summary))
                            .target_lock(None)
                            .snapshot_invalidations(0)
                            .observed_field_managers(Vec::new())
                            .last_remediation_at(None)
                            .wildcard_rbac(has_wildcard_rbac)
                            .unversioned_crd(has_unversioned_crd)
                            .ready(
                                "False",
                                "WaitingSiblingTargetControl",
                                format!(
                                    "target workload control held concurrently ({msg}); waiting for release before reassessing"
                                ),
                            )
                            .build();
                        cluster.update_cupel_status(
                            ctx.ns,
                            ctx.name,
                            next_rv.as_deref(),
                            wait_status,
                        )?;
                        return Ok(ReconcileOutcome::RequeueAfterSecs(
                            ctx.cupel.spec.prod_quiet_period_seconds.max(1),
                        ));
                    }
                    Err(err) => return Err(err),
                }
                teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;

                let status = ctx
                    .status(CupelPhase::CircuitBroken)
                    .observed_generation(Some(ctx.generation))
                    .last_assay(Some(summary))
                    .target_lock(Some(target_lock))
                    .snapshot_invalidations(0)
                    .observed_field_managers(Vec::new())
                    .last_remediation_at(None)
                    .wildcard_rbac(has_wildcard_rbac)
                    .unversioned_crd(has_unversioned_crd)
                    .ready(
                        "False",
                        "CircuitBroken",
                        "target scaled to 0 after write war",
                    )
                    .build();
                cluster.update_cupel_status(ctx.ns, ctx.name, next_rv.as_deref(), status)?;
                Ok(ReconcileOutcome::AwaitChange)
            } else {
                let deadline =
                    next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
                let summary = AssaySummary::new(
                    assay_id,
                    ctx.generation,
                    AssayVerdict::Oscillating,
                    plan.drift_class,
                    Some(plan.recommended_action),
                    vec![ResourceDivergence {
                        key,
                        kind: cupeler_types::DivergenceKind::StatusMismatch,
                        detail: format!(
                            "observed {rv_changes} alternating writes without generation advance"
                        ),
                        mismatched_status_rules: Vec::new(),
                    }],
                    Some("multi-controller write war detected in prod".into()),
                );
                let status = ctx
                    .status(CupelPhase::Oscillating)
                    .observed_generation(Some(ctx.generation))
                    .snapshot_invalidations(0)
                    .observed_field_managers(Vec::new())
                    .last_assay(Some(summary))
                    .next_assay_at(deadline)
                    .last_remediation_at(None)
                    .wildcard_rbac(has_wildcard_rbac)
                    .unversioned_crd(has_unversioned_crd)
                    .ready(
                        "False",
                        "Oscillating",
                        "production multi-controller write war detected",
                    )
                    .build();
                cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
                teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
                Ok(periodic(
                    ctx.now,
                    deadline,
                    ctx.cupel.spec.schedule_interval_seconds,
                ))
            }
        }
        QuiescenceVerdict::InsufficientSamples
        | QuiescenceVerdict::Settling { .. }
        | QuiescenceVerdict::Quiescent { .. } => unreachable!(),
    }
}

/// Reconciles the [`Cupel`] identified by `(ns, name)` using `cluster` and
/// `sandboxes`.
pub fn reconcile_cupel(
    ns: &str,
    name: &str,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let Some(cupel) = cluster.get_cupel(ns, name)? else {
        teardown_all_sandboxes(sandboxes, ns, name)?;
        return Ok(ReconcileOutcome::AwaitChange);
    };

    let now = cluster.now_secs();
    let mut ctx = ReconcileCtx::from_cupel(&cupel, ns, name, now);

    // 1. Finalizer deletion path: guarantee zero leaked sandboxes, fences, or circuit-breakers.
    if cupel.metadata.deletion_timestamp.is_some() {
        return finalize_cupel(&ctx, cluster, sandboxes);
    }

    // 2. Ensure our finalizer is present before touching external state.
    let mut finalizers = cupel.metadata.finalizers.clone().unwrap_or_default();
    if !finalizers.iter().any(|f| f == FINALIZER_NAME) {
        finalizers.push(FINALIZER_NAME.to_string());
        cluster.patch_cupel_finalizers(ns, name, ctx.rv, finalizers)?;
        return Ok(ReconcileOutcome::RequeueImmediate);
    }

    // 3. Validate semantic CupelSpec rules and release any previously locked target on invalid spec or retarget.
    if let Err(errs) = cupel.validate() {
        teardown_all_sandboxes(sandboxes, ns, name)?;
        let token = format!("invalid-g{}", ctx.generation);
        if let Some(lock) = ctx.prev_target_lock {
            release_target_effects(
                cluster,
                &ctx.owner_tag,
                &lock.target_namespace,
                &lock.target_ref,
                &lock.pause_annotation,
                &token,
            )?;
        }
        if cupel
            .spec
            .target_ref
            .namespace
            .as_deref()
            .is_none_or(|tns| tns == ctx.ns)
        {
            release_target_effects(
                cluster,
                &ctx.owner_tag,
                ctx.target_ns,
                &cupel.spec.target_ref,
                ctx.pause_annotation,
                &token,
            )?;
        }
        let status = ctx
            .status(CupelPhase::Inconclusive)
            .observed_generation(Some(ctx.generation))
            .last_assay(None)
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .last_remediation_at(None)
            .remediation_generation(None)
            .remediation_attempts(0)
            .wildcard_rbac(false)
            .unversioned_crd(false)
            .ready("False", "InvalidSpec", errs.join("; "))
            .build();
        cluster.update_cupel_status(ns, name, ctx.rv, status)?;
        return Ok(ReconcileOutcome::AwaitChange);
    }

    let target_changed = ctx
        .prev_target_lock
        .is_some_and(|lock| !lock_matches_spec(lock, &ctx));
    ctx.target_changed = target_changed;
    if let Some(lock) = ctx.prev_target_lock
        && target_changed
    {
        release_target_effects(
            cluster,
            &ctx.owner_tag,
            &lock.target_namespace,
            &lock.target_ref,
            &lock.pause_annotation,
            &format!("retarget-g{}", ctx.generation),
        )?;
        teardown_all_sandboxes(sandboxes, ns, name)?;
    }

    // 4. Tear down sandboxes belonging to older Cupel generations.
    teardown_stale_sandboxes(sandboxes, ns, name, ctx.generation)?;

    let target_st = match cluster.target_workload_status(ctx.target_ns, &cupel.spec.target_ref) {
        Ok(st) => st,
        Err(PortError::NotFound(msg)) => {
            return target_not_found_outcome(&ctx, &msg, cluster, sandboxes);
        }
        Err(err) => return Err(err),
    };
    ctx.active_target_id = Some((target_st.uid.clone(), target_st.generation));

    // 5. Drive own active fence before handling any external breaker latch.
    if let Some(outcome) = drive_active_fence(&ctx, &target_st, cluster, sandboxes)? {
        return Ok(outcome);
    }

    // 6. Durable circuit-breaker latch check & generation/mode re-arming.
    if let Some(outcome) = handle_circuit_breaker(&ctx, &target_st, cluster, sandboxes)? {
        return Ok(outcome);
    }

    // 6b. Wait cleanly when another Cupel currently holds a scrub fence on this target.
    let sibling_fence_owner = target_st
        .annotations
        .get(FENCED_BY_ANNOTATION)
        .map(String::as_str)
        .filter(|owner| *owner != ctx.owner_tag.as_str());
    let has_foreign_fence_plan = sibling_fence_owner.is_some()
        || (target_st.annotations.contains_key(FENCE_PLAN_ANNOTATION)
            && target_st
                .annotations
                .get(FENCED_BY_ANNOTATION)
                .map(String::as_str)
                != Some(ctx.owner_tag.as_str()));
    if has_foreign_fence_plan {
        let holder = sibling_fence_owner.unwrap_or("another owner");
        ctx.lock_verified_absent = true;
        teardown_all_sandboxes(sandboxes, ns, name)?;
        let status = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .last_remediation_at(None)
            .ready(
                "False",
                "WaitingSiblingFenceRelease",
                format!(
                    "target workload is currently fenced by {holder}; waiting for release before reassessing"
                ),
            )
            .build();
        cluster.update_cupel_status(ns, name, ctx.rv, status)?;
        return Ok(ReconcileOutcome::RequeueAfterSecs(
            cupel.spec.prod_quiet_period_seconds.max(1),
        ));
    }
    ctx.lock_verified_absent = true;

    // 7. Terminal state idempotency while waiting for periodic re-assay deadline.
    let active_sandboxes = sandboxes.active_sandboxes(ns, name);
    if !target_changed
        && let Some(st) = ctx.prev_status
        && st.observed_generation == Some(ctx.generation)
        && st.active_assay.is_none()
        && active_sandboxes.is_empty()
        && is_settled_for_generation(st, &cupel.spec, ctx.generation)
    {
        if cupel.spec.schedule_interval_seconds == 0
            || has_ready_reason(
                st,
                &[
                    "InvalidSpec",
                    "UnauthorizedDiscoveryPolicy",
                    "DiscoveryIncomplete",
                ],
            )
        {
            return Ok(ReconcileOutcome::AwaitChange);
        }
        let due = st.next_assay_at_secs.is_none_or(|deadline| now >= deadline);
        if !due {
            return Ok(periodic(
                now,
                st.next_assay_at_secs,
                cupel.spec.schedule_interval_seconds,
            ));
        }
    }

    // 8. Active-assay fast-path: poll sandbox without snapshotting prod until settled.
    if let Some(outcome) = poll_active_assay(&ctx, &target_st, cluster, sandboxes)? {
        return Ok(outcome);
    }

    // 9. Post-remediation rollout readiness + fresh prod quiet period enforcement.
    if !target_st.is_rollout_complete() {
        let status = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .snapshot_invalidations(ctx.prev_snapshot_invalidations)
            .ready(
                "False",
                "WaitingTargetRollout",
                "waiting for target Deployment rollout to finish after remediation",
            )
            .build();
        cluster.update_cupel_status(ns, name, ctx.rv, status)?;
        return Ok(ReconcileOutcome::RequeueAfterSecs(
            cupel.spec.prod_quiet_period_seconds.max(1),
        ));
    }
    if let Some(rem_ts) = ctx.prev_last_rem_at {
        let quiet_due = rem_ts.saturating_add(cupel.spec.prod_quiet_period_seconds);
        if now < quiet_due {
            let status = ctx
                .status(CupelPhase::WaitingProdQuiescent)
                .snapshot_invalidations(ctx.prev_snapshot_invalidations)
                .ready(
                    "False",
                    "WaitingPostRemediationQuiet",
                    "waiting for post-remediation prodQuietPeriodSeconds window",
                )
                .build();
            cluster.update_cupel_status(ns, name, ctx.rv, status)?;
            return Ok(ReconcileOutcome::RequeueAfterSecs((quiet_due - now).max(1)));
        }
    }

    // 10. Inspect target, validate RBAC bounds, and guard against empty discovery footprint.
    let (target_info, mut footprint) = match inspect_and_discover(&ctx, cluster, sandboxes)? {
        Ok(pair) => pair,
        Err(early) => return Ok(early),
    };
    let reusable_managers = ctx.reusable_observed_managers(&target_st, target_changed);
    if !reusable_managers.is_empty() {
        footprint.add_confirmed_managers(reusable_managers);
    }

    // 11. Evaluate production quiescence and oscillation/write wars.
    let frames = cluster.observation_frames(
        ctx.target_ns,
        &cupel.spec.target_ref,
        &footprint,
        ctx.prev_last_rem_at,
    )?;
    let verdict = evaluate_quiescence(
        &frames,
        cupel.spec.prod_quiet_period_seconds,
        PROD_OSCILLATION_CHURN_THRESHOLD,
        Some(&footprint.target_managers),
        ctx.prev_last_rem_at,
    );

    match verdict {
        QuiescenceVerdict::InsufficientSamples | QuiescenceVerdict::Settling { .. } => {
            let status = ctx
                .status(CupelPhase::WaitingProdQuiescent)
                .snapshot_invalidations(ctx.prev_snapshot_invalidations)
                .wildcard_rbac(footprint.has_wildcard_rbac)
                .unversioned_crd(footprint.has_unversioned_custom_resources)
                .ready(
                    "False",
                    "WaitingProdQuiescent",
                    "waiting for production write churn to settle",
                )
                .build();
            cluster.update_cupel_status(ns, name, ctx.rv, status)?;
            Ok(ReconcileOutcome::RequeueAfterSecs(
                cupel.spec.prod_quiet_period_seconds.max(1),
            ))
        }
        QuiescenceVerdict::SingleControllerHotLoop { .. }
        | QuiescenceVerdict::TwoControllerWriteWar { .. } => handle_oscillation(
            &ctx,
            verdict,
            footprint.has_wildcard_rbac,
            footprint.has_unversioned_custom_resources,
            cluster,
            sandboxes,
        ),
        QuiescenceVerdict::Quiescent { .. } => {
            // 12. Snapshot & sanitize inputs, reuse matching active sandbox on retry or
            //     boot a new digest-bound sandbox, and poll result.
            let prod = cluster.snapshot_cluster(&footprint, ctx.target_ns)?;
            let seed = Arc::new(sanitize_snapshot(
                &prod,
                &footprint,
                &cupel.spec,
                ctx.target_ns,
            ));
            let snapshot_digest = seed.digest();
            let confirmed_field_managers: Vec<String> =
                footprint.confirmed_field_managers.iter().cloned().collect();

            let existing_match = sandboxes.active_sandboxes(ns, name).into_iter().find(|sb| {
                sb.started_generation == ctx.generation
                    && sb.snapshot_digest == snapshot_digest
                    && sb.target_uid == target_st.uid
                    && sb.target_generation == target_st.generation
            });

            let (assay_id, sandbox_namespace, run_seq) = if let Some(sb) = existing_match {
                let recovered_seq = sb.run_seq.max(ctx.prev_counter).max(1);
                (sb.assay_id, sb.sandbox_namespace, recovered_seq)
            } else {
                teardown_all_sandboxes(sandboxes, ns, name)?;
                let run_seq = ctx.prev_counter.saturating_add(1);
                let assay_id = build_assay_id(&cupel, ns, name, ctx.generation, run_seq);
                let sandbox_namespace = format!("cupeler-assay-{assay_id}");
                if let Err(err) = sandboxes.ensure_sandbox(SandboxRequest {
                    assay_id: assay_id.clone(),
                    run_seq,
                    sandbox_namespace: sandbox_namespace.clone(),
                    cupel_ns: ns.to_string(),
                    cupel_name: name.to_string(),
                    started_generation: ctx.generation,
                    target_uid: target_st.uid.clone(),
                    target_generation: target_st.generation,
                    snapshot_digest: snapshot_digest.clone(),
                    seed: Arc::clone(&seed),
                    oracle_quiet_period_secs: cupel.spec.oracle_quiet_period_seconds,
                    max_settle_timeout_secs: cupel.spec.max_settle_timeout_seconds,
                }) {
                    match err {
                        SandboxError::MissingNamespace(msg)
                        | SandboxError::InvalidManifest(msg) => {
                            return finish_timeout_or_failure(
                                &ctx,
                                TerminalAssayOutcome {
                                    assay_id,
                                    run_seq,
                                    verdict: AssayVerdict::SandboxFailed,
                                    reason: "SandboxFailed",
                                    message: msg,
                                    drift_class: None,
                                    has_wildcard_rbac: footprint.has_wildcard_rbac,
                                    has_unversioned_crd: footprint.has_unversioned_custom_resources,
                                },
                                cluster,
                                sandboxes,
                            );
                        }
                        other => return Err(PortError::Sandbox(other)),
                    }
                }
                (assay_id, sandbox_namespace, run_seq)
            };

            match sandboxes.poll_sandbox(&assay_id)? {
                ShadowPollStatus::Settling { .. } => {
                    let status = ctx
                        .status(CupelPhase::RunningShadow)
                        .run_seq(run_seq)
                        .snapshot_invalidations(ctx.prev_snapshot_invalidations)
                        .active_assay(Some(ActiveAssayStatus {
                            assay_id,
                            run_seq,
                            sandbox_namespace,
                            started_generation: ctx.generation,
                            target_uid: target_st.uid.clone(),
                            target_generation: target_st.generation,
                            snapshot_digest,
                            confirmed_field_managers,
                            remediating: false,
                        }))
                        .wildcard_rbac(footprint.has_wildcard_rbac)
                        .unversioned_crd(footprint.has_unversioned_custom_resources)
                        .ready(
                            "False",
                            "RunningShadow",
                            "scratch shadow controller is settling",
                        )
                        .build();
                    cluster.update_cupel_status(ns, name, ctx.rv, status)?;
                    Ok(ReconcileOutcome::RequeueAfterSecs(
                        shadow_poll_interval_secs(&cupel.spec),
                    ))
                }
                ShadowPollStatus::TimedOut { elapsed_secs } => finish_timeout_or_failure(
                    &ctx,
                    TerminalAssayOutcome {
                        assay_id,
                        run_seq,
                        verdict: AssayVerdict::ShadowTimedOut,
                        reason: "ShadowTimedOut",
                        message: format!(
                            "shadow controller failed to settle within {elapsed_secs}s"
                        ),
                        drift_class: Some(DriftClass::WriteWarOrHotLoop),
                        has_wildcard_rbac: footprint.has_wildcard_rbac,
                        has_unversioned_crd: footprint.has_unversioned_custom_resources,
                    },
                    cluster,
                    sandboxes,
                ),
                ShadowPollStatus::Failed { reason } => finish_timeout_or_failure(
                    &ctx,
                    TerminalAssayOutcome {
                        assay_id,
                        run_seq,
                        verdict: AssayVerdict::SandboxFailed,
                        reason: "SandboxFailed",
                        message: reason,
                        drift_class: None,
                        has_wildcard_rbac: footprint.has_wildcard_rbac,
                        has_unversioned_crd: footprint.has_unversioned_custom_resources,
                    },
                    cluster,
                    sandboxes,
                ),
                ShadowPollStatus::Quiescent(shadow_snap) => handle_quiescent_shadow(
                    QuiescentShadowCtx {
                        ctx: &ctx,
                        assay_id,
                        run_seq,
                        prod,
                        shadow_snap,
                        boot_seed: seed.as_ref(),
                        baseline_seed: seed.as_ref(),
                        target_info,
                        footprint,
                    },
                    cluster,
                    sandboxes,
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::port::{
        CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION, DEFAULT_PAUSE_ANNOTATION,
        InMemoryCluster, ObjectPreconditions, PRE_FENCE_REPLICAS_ANNOTATION,
        RESTARTED_GEN_ANNOTATION, TargetWorkloadState, TargetWorkloadStatus,
    };
    use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint, RbacRule};
    use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
    use cupeler_sandbox::backend::InMemorySandboxBackend;
    use cupeler_types::{
        ChildSelector, Cupel, CupelSpec, DiffPolicy, GvrSelector, ObjectKey, StatusStripRule,
        TargetRef,
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use serde_json::json;

    fn sample_cupel(mode: AssayMode) -> Cupel {
        Cupel {
            metadata: ObjectMeta {
                name: Some("cpl".into()),
                namespace: Some("minkgw-system".into()),
                ..Default::default()
            },
            spec: CupelSpec {
                target_ref: TargetRef {
                    api_version: "apps/v1".into(),
                    kind: "Deployment".into(),
                    name: "minkgw-controller".into(),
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

    fn setup_cluster(mode: AssayMode) -> InMemoryCluster {
        let mut cluster = InMemoryCluster::default();
        cluster.upsert_cupel(sample_cupel(mode));
        cluster.workloads.insert(
            ("minkgw-system".into(), "minkgw-controller".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo {
                    deployment_name: "minkgw-controller".into(),
                    namespace: "minkgw-system".into(),
                    service_account: "minkgw-sa".into(),
                    container_name: "controller".into(),
                    image: "ghcr.io/minkgw/controller:v0.7.0".into(),
                    args: vec!["--leader-elect=true".into()],
                    rbac_rules: vec![
                        RbacRule {
                            api_groups: vec!["gateway.networking.k8s.io".into()],
                            resources: vec!["tcproutes".into()],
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
                    ],
                    served_versions: BTreeMap::from([
                        (
                            ("gateway.networking.k8s.io".into(), "tcproutes".into()),
                            "v1".into(),
                        ),
                        (
                            ("gateway.networking.k8s.io".into(), "gateways".into()),
                            "v1".into(),
                        ),
                    ]),
                    ..ControllerTargetInfo::default()
                },
                uid: "deploy-uid-1".into(),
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
            },
        );
        cluster
    }

    #[test]
    fn clean_audit_converges_and_cleans_up_on_delete() {
        let mut cluster = setup_cluster(AssayMode::Audit);
        let mut sandboxes = InMemorySandboxBackend {
            start_settling: true,
            ..Default::default()
        };

        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("boot"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );
        assert_eq!(sandboxes.active_sandboxes("minkgw-system", "cpl").len(), 1);

        sandboxes.advance_all();
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("diff"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert!(
            sandboxes
                .active_sandboxes("minkgw-system", "cpl")
                .is_empty()
        );
        let cpl = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some");
        let st = cpl.status.expect("st");
        assert_eq!(st.phase, CupelPhase::Converged);
        assert_eq!(st.assay_run_counter, 1);

        cluster.request_delete_cupel("minkgw-system", "cpl");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("del"),
            ReconcileOutcome::AwaitChange
        );
        assert!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .is_none()
        );
    }

    #[test]
    fn shadow_timeout_records_timeout_verdict() {
        let mut cluster = setup_cluster(AssayMode::Audit);
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::TimedOut { elapsed_secs: 180 }),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("timeout");
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Diverged);
        assert_eq!(
            st.last_assay.expect("last").verdict,
            AssayVerdict::ShadowTimedOut
        );
        assert!(
            sandboxes
                .active_sandboxes("minkgw-system", "cpl")
                .is_empty()
        );
    }

    #[test]
    fn bounce_remediation_runs_on_missed_creation_and_waits_for_quiet_period() {
        let mut cluster = setup_cluster(AssayMode::Remediate);
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
            svc_key,
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
        ));
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        let out =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("rem");
        assert_eq!(out, ReconcileOutcome::RequeueAfterSecs(30));
        let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert!(
            w.template_annotations
                .contains_key(RESTARTED_GEN_ANNOTATION)
        );
    }

    #[test]
    fn waiting_prod_quiescent_and_oscillation_audit_and_circuit_break() {
        use cupeler_core::quiescence::{ObjectVersionSample, ObservationFrame};

        let mut cluster = setup_cluster(AssayMode::Audit);
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "svc");
        cluster.custom_frames = Some(vec![
            ObservationFrame {
                timestamp_secs: 0,
                versions: BTreeMap::from([(
                    svc_key.clone(),
                    ObjectVersionSample {
                        generation: Some(1),
                        resource_version: "1".into(),
                        last_manager: None,
                        field_owners: BTreeMap::new(),
                    },
                )]),
            },
            ObservationFrame {
                timestamp_secs: 5,
                versions: BTreeMap::from([(
                    svc_key.clone(),
                    ObjectVersionSample {
                        generation: Some(1),
                        resource_version: "2".into(),
                        last_manager: None,
                        field_owners: BTreeMap::new(),
                    },
                )]),
            },
        ]);

        let mut sandboxes = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        let wait_out =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("wait");
        assert_eq!(wait_out, ReconcileOutcome::RequeueAfterSecs(30));
        assert_eq!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .expect("some")
                .status
                .expect("st")
                .phase,
            CupelPhase::WaitingProdQuiescent
        );

        // Two-controller write war in Audit mode -> Oscillating
        cluster.custom_frames = None;
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("workload");
        w.write_war_active = true;
        w.contested_key = Some(svc_key);

        let osc_out =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("osc");
        assert_eq!(osc_out, ReconcileOutcome::RequeueAfterSecs(300));
        assert_eq!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .expect("some")
                .status
                .expect("st")
                .phase,
            CupelPhase::Oscillating
        );
        // Terminal Audit Oscillating is idempotent on repeat reconcile.
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("idem"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );

        // Switch Cupel mode to Remediate -> CircuitBreak -> durable latch on repeat.
        cluster.upsert_cupel(sample_cupel(AssayMode::Remediate));
        let cb_out =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cb");
        assert_eq!(cb_out, ReconcileOutcome::AwaitChange);
        let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w.replicas, 0);
        assert_eq!(
            w.annotations
                .get(CIRCUIT_BROKEN_ANNOTATION)
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            w.annotations
                .get(CIRCUIT_BROKEN_BY_ANNOTATION)
                .map(String::as_str),
            Some("minkgw-system/cpl")
        );
        assert_eq!(
            w.annotations
                .get(CIRCUIT_BROKEN_GEN_ANNOTATION)
                .map(String::as_str),
            Some("2")
        );

        // Durable circuit-breaker latch holds at same generation even if Cupel status is cleared.
        let mut cpl = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some");
        cpl.status = None;
        cluster
            .cupels
            .insert(("minkgw-system".into(), "cpl".into()), cpl);
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("latch"),
            ReconcileOutcome::AwaitChange
        );
        assert_eq!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .expect("some")
                .status
                .expect("st")
                .phase,
            CupelPhase::CircuitBroken
        );
    }

    #[test]
    fn fence_scrub_restart_and_mid_fence_delete_and_port_conflicts() {
        let mut cluster = setup_cluster(AssayMode::Audit);
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let svc_gvr = GvrSelector::core("v1", "services");
        let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
        let orphan_key = ObjectKey::namespaced(svc_gvr, "infra", "leaked");

        cluster.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "5"},
                "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leaked",
                    "namespace": "infra",
                    "uid": "svc-leaked-1",
                    "resourceVersion": "7",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "TCPRoute",
                        "name": "deleted-route",
                        "uid": "gone-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let mut clean_shadow = ClusterSnapshot::default();
        clean_shadow.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
            }),
        ));

        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
            ..Default::default()
        };

        // Audit mode flags Diverged without touching prod.
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("audit"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert_eq!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .expect("some")
                .status
                .expect("st")
                .phase,
            CupelPhase::Diverged
        );

        // Switch to Remediate -> fences target cleanly before scrubbing.
        cluster.upsert_cupel(sample_cupel(AssayMode::Remediate));
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );
        assert!(cluster.objects.get(&orphan_key).is_some());

        // Next reconcile drains, executes persisted scrub plan, unfences, and enters quiet period.
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("scrub"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        assert!(cluster.objects.get(&orphan_key).is_none());
        assert!(
            cluster
                .objects
                .get(&route_key)
                .expect("route")
                .raw
                .get("status")
                .is_none()
        );
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            1
        );

        // After quiet period elapses, verification assay converges!
        cluster.now_secs += 30;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("verify"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert_eq!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .expect("some")
                .status
                .expect("st")
                .phase,
            CupelPhase::Converged
        );

        // Mid-fence deletion unfences cleanly and removes Cupel; stale sandbox on missing Cupel cleans up.
        cluster
            .apply_target_fence(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("minkgw-system/cpl"),
                None,
            )
            .expect("fence");
        // Conflicting fence owner returns Conflict without overwriting fenced-by.
        assert!(matches!(
            cluster.apply_target_fence(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("other/cpl"),
                None,
            ),
            Err(PortError::Conflict(_))
        ));
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())]
                .annotations
                .get(FENCED_BY_ANNOTATION)
                .map(String::as_str),
            Some("minkgw-system/cpl")
        );
        // Mismatched unfence owner is a safe no-op.
        cluster
            .unfence_and_restart_target(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("other/cpl"),
                "tok",
            )
            .expect("noop");
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );
        // Circuit-breaking while already fenced fails closed with Conflict.
        assert!(matches!(
            cluster.circuit_break_target(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                "minkgw-system/cpl",
                1,
                false,
            ),
            Err(PortError::Conflict(_))
        ));
        cluster
            .unfence_and_restart_target(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("minkgw-system/cpl"),
                "tok-unfence-for-cb",
            )
            .expect("unfence");
        cluster
            .circuit_break_target(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                "minkgw-system/cpl",
                1,
                false,
            )
            .expect("cb");
        assert!(matches!(
            cluster.circuit_break_target(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                "other/cpl",
                1,
                false,
            ),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            cluster.apply_target_fence(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("other/cpl"),
                None,
            ),
            Err(PortError::Conflict(_))
        ));
        cluster
            .clear_circuit_breaker(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                "minkgw-system/cpl",
                "tok-clear",
            )
            .expect("clear-cb");
        cluster
            .apply_target_fence(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("minkgw-system/cpl"),
                None,
            )
            .expect("re-fence-before-delete");

        cluster.request_delete_cupel("minkgw-system", "cpl");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("del");
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            1
        );

        // Reconciling a deleted/missing Cupel tears down leftover sandboxes.
        sandboxes
            .ensure_sandbox(SandboxRequest {
                assay_id: "orphan-sb".into(),
                run_seq: 1,
                sandbox_namespace: "cupeler-assay-orphan-sb".into(),
                cupel_ns: "minkgw-system".into(),
                cupel_name: "cpl".into(),
                started_generation: 1,
                target_uid: "deploy-uid-1".into(),
                target_generation: 1,
                snapshot_digest: String::new(),
                seed: Default::default(),
                oracle_quiet_period_secs: 15,
                max_settle_timeout_secs: 180,
            })
            .expect("ensure");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("gone");
        assert!(
            sandboxes
                .active_sandboxes("minkgw-system", "cpl")
                .is_empty()
        );

        // Exercise InMemoryCluster enqueue_initial_list, Conflict, NotFound, and immediate delete.
        cluster.upsert_cupel(sample_cupel(AssayMode::Audit));
        cluster.enqueue_initial_list();
        assert_eq!(cluster.watch_queue.len(), 1);
        assert!(matches!(
            cluster.patch_cupel_finalizers("minkgw-system", "cpl", Some("wrong-rv"), vec![]),
            Err(PortError::Conflict(_))
        ));
        assert!(matches!(
            cluster.update_cupel_status(
                "minkgw-system",
                "cpl",
                Some("wrong-rv"),
                CupelStatus::default()
            ),
            Err(PortError::Conflict(_))
        ));
        cluster.request_delete_cupel("minkgw-system", "cpl");
        assert!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .is_none()
        );
    }

    struct FailOnceCluster {
        inner: InMemoryCluster,
        fail_target_read_once: bool,
        fail_strip_once: bool,
        fail_status_update_once: bool,
    }

    impl ClusterPort for FailOnceCluster {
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
            if self.fail_status_update_once {
                self.fail_status_update_once = false;
                return Err(PortError::Conflict(
                    "simulated status write conflict".into(),
                ));
            }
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
            if self.fail_target_read_once {
                return Err(PortError::Transport("transient target read error".into()));
            }
            self.inner.target_workload_status(ns, target_ref)
        }

        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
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
            self.inner.apply_target_fence(
                ns,
                target_ref,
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
            if self.fail_strip_once {
                self.fail_strip_once = false;
                return Err(PortError::Transport(
                    "simulated transient strip transport error".into(),
                ));
            }
            self.inner
                .strip_object_status(target_ns, target_ref, key, rules, preconditions)
        }
    }

    #[test]
    fn failed_target_read_on_delete_keeps_finalizer_and_restores_three_replicas() {
        let mut inner = setup_cluster(AssayMode::Remediate);
        inner
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("workload")
            .replicas = 3;

        let mut sandboxes = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sandboxes).expect("fin");

        inner
            .apply_target_fence(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                DEFAULT_PAUSE_ANNOTATION,
                Some("minkgw-system/cpl"),
                None,
            )
            .expect("fence");
        assert_eq!(
            inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );
        inner.request_delete_cupel("minkgw-system", "cpl");

        let mut cluster = FailOnceCluster {
            inner,
            fail_target_read_once: true,
            fail_strip_once: false,
            fail_status_update_once: false,
        };
        assert!(reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).is_err());

        // Finalizer must still be present and target must remain fenced until read succeeds.
        let cpl = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cupel retained");
        assert!(
            cpl.metadata
                .finalizers
                .unwrap_or_default()
                .contains(&FINALIZER_NAME.to_string())
        );

        cluster.fail_target_read_once = false;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("retry"),
            ReconcileOutcome::AwaitChange
        );
        assert!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .is_none()
        );
        let w = &cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w.replicas, 3);
        assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
        assert!(!w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION));
    }

    #[test]
    fn mid_scrub_failure_resumes_incomplete_plan_before_unfencing_and_restores_three_replicas() {
        let mut inner = setup_cluster(AssayMode::Remediate);
        inner
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("workload")
            .replicas = 3;

        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let svc_gvr = GvrSelector::core("v1", "services");
        let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
        let orphan_key = ObjectKey::namespaced(svc_gvr, "infra", "leaked");

        inner.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "5"},
                "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
            }),
        ));
        inner.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leaked",
                    "namespace": "infra",
                    "uid": "svc-leaked-1",
                    "resourceVersion": "7",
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

        let mut clean_shadow = ClusterSnapshot::default();
        clean_shadow.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
            }),
        ));
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
            ..Default::default()
        };

        let mut cluster = FailOnceCluster {
            inner,
            fail_target_read_once: false,
            fail_strip_once: true,
            fail_status_update_once: false,
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");

        // Pass 1 fences target cleanly; next pass runs drive_active_fence where strip hits transient Transport error.
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );
        assert!(reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).is_err());
        assert!(cluster.inner.objects.get(&orphan_key).is_none());
        assert!(
            cluster
                .inner
                .objects
                .get(&route_key)
                .expect("route")
                .raw
                .get("status")
                .is_some()
        );
        let fenced_w =
            &cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(fenced_w.replicas, 0);
        assert_eq!(
            fenced_w
                .annotations
                .get(PRE_FENCE_REPLICAS_ANNOTATION)
                .map(String::as_str),
            Some("3")
        );

        // Retry replays the incomplete scrub plan BEFORE unfencing back to 3 replicas.
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("resume"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        assert!(
            cluster
                .inner
                .objects
                .get(&route_key)
                .expect("route")
                .raw
                .get("status")
                .is_none()
        );
        let resumed_w =
            &cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(resumed_w.replicas, 3);
        assert!(!resumed_w.annotations.contains_key(FENCED_BY_ANNOTATION));
        assert!(!resumed_w.annotations.contains_key(FENCE_PLAN_ANNOTATION));
        assert!(
            resumed_w
                .template_annotations
                .contains_key(RESTARTED_GEN_ANNOTATION)
        );
    }

    #[test]
    fn zero_replica_target_is_preserved_across_fence_and_unfence() {
        let mut cluster = setup_cluster(AssayMode::Remediate);
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("workload")
            .replicas = 0;

        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leaked");
        cluster.objects.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leaked",
                    "namespace": "infra",
                    "uid": "svc-zero-1",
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

        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("scrub"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        assert!(cluster.objects.get(&svc_key).is_none());
        let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w.replicas, 0);
        assert!(
            !w.template_annotations
                .contains_key(RESTARTED_GEN_ANNOTATION)
        );

        cluster.now_secs += 30;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("conv"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
    }

    #[test]
    fn pod_owned_v1_service_survives_remediate_when_target_reads_configmaps() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let pod_gvr = GvrSelector::core("v1", "pods");
        let svc_gvr = GvrSelector::core("v1", "services");

        let mut cluster = setup_cluster(AssayMode::Remediate);
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("workload")
            .info
            .rbac_rules = vec![
            RbacRule {
                api_groups: vec!["".into()],
                resources: vec!["configmaps".into()],
                verbs: vec!["get".into(), "list".into(), "watch".into()],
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
        ];

        let cm_key = ObjectKey::namespaced(cm_gvr, "apps", "cfg");
        let pod_key = ObjectKey::namespaced(pod_gvr, "apps", "web-0");
        let pod_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "unrelated-pod-svc");
        let orphan_key = ObjectKey::namespaced(svc_gvr, "apps", "leaked-cm-svc");

        cluster.objects.insert(StoredObject::new(
            cm_key,
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg", "namespace": "apps", "uid": "cm-1"}}),
        ));
        cluster.objects.insert(StoredObject::new(
            pod_key,
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web-0", "namespace": "apps", "uid": "pod-1"}}),
        ));
        cluster.objects.insert(StoredObject::new(
            pod_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "unrelated-pod-svc",
                    "namespace": "apps",
                    "uid": "svc-pod",
                    "ownerReferences": [{"apiVersion": "v1", "kind": "Pod", "name": "web-0", "uid": "pod-1", "controller": true}]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leaked-cm-svc",
                    "namespace": "apps",
                    "uid": "svc-leaked-cm",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "deleted-cm",
                        "uid": "deleted-cm-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        // Shadow sees sanitized seed (with Pod-owned Service preserved, leaked-cm-svc stripped).
        let mut sandboxes = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("scrub"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        assert!(cluster.objects.get(&pod_svc_key).is_some());
        assert!(cluster.objects.get(&orphan_key).is_none());
    }

    #[test]
    fn mid_shadow_prod_change_invalidates_stale_sandbox_and_restarts_assay() {
        let mut cluster = setup_cluster(AssayMode::Audit);
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
        cluster.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "10", "generation": 1}
            }),
        ));

        let mut sandboxes = InMemorySandboxBackend {
            start_settling: true,
            ..Default::default()
        };

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("boot1"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );
        assert_eq!(sandboxes.total_provisioned, 1);

        // While the first sandbox settles, prod mutates quietly to generation 2 / resourceVersion 11.
        cluster.objects.insert(StoredObject::new(
            route_key,
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "11", "generation": 2}
            }),
        ));
        sandboxes.advance_all();

        // Must discard stale sandbox with SnapshotChanged -> RequeueImmediate, then provision a fresh sandbox.
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes)
                .expect("invalidate"),
            ReconcileOutcome::RequeueImmediate
        );
        assert!(
            sandboxes
                .active_sandboxes("minkgw-system", "cpl")
                .is_empty()
        );
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("rebound"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );
        assert_eq!(sandboxes.total_provisioned, 2);
        assert_eq!(sandboxes.active_sandboxes("minkgw-system", "cpl").len(), 1);

        sandboxes.advance_all();
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("conv"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cupel")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Converged);
        assert_eq!(st.snapshot_invalidation_count, 0);
    }

    #[test]
    fn periodic_timer_skips_early_wakeups_and_runs_fresh_assay_at_deadline() {
        let mut cluster = setup_cluster(AssayMode::Audit);
        cluster.now_secs = 1_000;
        let mut sandboxes = InMemorySandboxBackend::default();

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("conv1"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert_eq!(sandboxes.total_provisioned, 1);
        assert_eq!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .expect("cpl")
                .status
                .expect("st")
                .next_assay_at_secs,
            Some(1_300)
        );

        // Early wakeup before deadline is an observable-free no-op.
        cluster.now_secs = 1_100;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("early"),
            ReconcileOutcome::RequeueAfterSecs(200)
        );
        assert_eq!(sandboxes.total_provisioned, 1);

        // Once clock reaches deadline, controller runs a fresh assay and schedules next deadline.
        cluster.now_secs = 1_300;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("due"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert_eq!(sandboxes.total_provisioned, 2);
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.next_assay_at_secs, Some(1_600));
        assert_eq!(st.assay_run_counter, 2);
        assert!(st.last_assay.expect("last").assay_id.ends_with("-g1-r2"));
    }

    #[test]
    fn persistent_spec_mismatch_bounds_retries_and_backs_off() {
        let mut cluster = setup_cluster(AssayMode::Remediate);
        let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
        let svc_gvr = GvrSelector::core("v1", "services");
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("workload")
            .info
            .rbac_rules
            .push(RbacRule {
                api_groups: vec!["gateway.networking.k8s.io".into()],
                resources: vec!["gateways".into()],
                verbs: vec!["get".into(), "list".into(), "watch".into()],
                ..RbacRule::default()
            });

        cluster.objects.insert(StoredObject::new(
            ObjectKey::namespaced(gw_gvr, "infra", "gw"),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-1", "generation": 1}
            }),
        ));
        let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");
        cluster.objects.insert(StoredObject::new(
            svc_key.clone(),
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
                        "uid": "gw-1",
                        "controller": true
                    }]
                },
                "spec": {"type": "LoadBalancer"}
            }),
        ));

        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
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
                        "uid": "gw-1",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
            ..Default::default()
        };

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        // Attempt 1 runs Fence + Unfence across RequeueImmediate -> post-remediation wait.
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("att1"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("unfence"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );

        cluster.now_secs += 30;
        // Verification assay still sees SpecMismatch: must back off in Diverged without retrying.
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("backoff"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Diverged);
        assert_eq!(st.remediation_attempts, 1);
        assert_eq!(st.remediation_generation, Some(1));
        assert_eq!(st.conditions[0].reason, "RemediationExhausted");
    }

    #[test]
    fn rejects_cross_namespace_target_and_unauthorized_cross_namespace_selectors() {
        // Case A: cross-namespace targetRef fails validation before touching cluster or booting sandbox.
        let mut cluster = setup_cluster(AssayMode::Remediate);
        let mut cpl = sample_cupel(AssayMode::Remediate);
        cpl.spec.target_ref.namespace = Some("kube-system".into());
        cluster.upsert_cupel(cpl);
        let mut sandboxes = InMemorySandboxBackend::default();

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        let out =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("val");
        assert_eq!(out, ReconcileOutcome::AwaitChange);
        assert_eq!(sandboxes.total_provisioned, 0);
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Inconclusive);
        assert_eq!(st.conditions[0].reason, "InvalidSpec");

        // Case B: unauthorized cross-namespace selector in kube-system (target SA only has namespaced minkgw-system RBAC).
        let mut cluster2 = InMemoryCluster::default();
        let mut cpl2 = sample_cupel(AssayMode::Remediate);
        cpl2.spec.discovery.extra_child_selectors = vec![ChildSelector {
            gvr: GvrSelector::core("v1", "secrets"),
            namespace: Some("kube-system".into()),
            match_labels: BTreeMap::new(),
        }];
        cluster2.upsert_cupel(cpl2);
        cluster2.workloads.insert(
            ("minkgw-system".into(), "minkgw-controller".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo {
                    deployment_name: "minkgw-controller".into(),
                    namespace: "minkgw-system".into(),
                    service_account: "tenant-sa".into(),
                    rbac_rules: vec![RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["services".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into(), "delete".into()],
                        namespace: Some("minkgw-system".into()),
                        ..RbacRule::default()
                    }],
                    ..ControllerTargetInfo::default()
                },
                uid: "deploy-uid-case-b".into(),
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
            },
        );
        let mut sb2 = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("fin");
        let out2 =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("unauth");
        assert_eq!(out2, ReconcileOutcome::AwaitChange);
        assert_eq!(sb2.total_provisioned, 0);
        let st2 = cluster2
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st2.phase, CupelPhase::Inconclusive);
        assert_eq!(st2.conditions[0].reason, "UnauthorizedDiscoveryPolicy");
    }

    #[test]
    fn single_controller_hot_loop_does_not_circuit_break_and_kubelet_writes_are_ignored() {
        use cupeler_core::quiescence::{ObjectVersionSample, ObservationFrame};

        let mut cluster = setup_cluster(AssayMode::Remediate);
        let node_key = ObjectKey::cluster(GvrSelector::core("v1", "nodes"), "worker-1");
        let route_key = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
            "apps",
            "r",
        );

        // Part A: kubelet Node heartbeats (writer not in target_managers) do NOT trigger hot loop or circuit break.
        cluster.custom_frames = Some(
            [10u64, 20, 30, 40]
                .into_iter()
                .enumerate()
                .map(|(i, ts)| ObservationFrame {
                    timestamp_secs: ts,
                    versions: BTreeMap::from([(
                        node_key.clone(),
                        ObjectVersionSample {
                            generation: None,
                            resource_version: format!("{}", i + 1),
                            last_manager: Some("kubelet".into()),
                            field_owners: BTreeMap::new(),
                        },
                    )]),
                })
                .collect(),
        );

        let mut sandboxes = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        let wait_out =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("wait");
        assert_eq!(wait_out, ReconcileOutcome::RequeueAfterSecs(30));
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            1
        );

        // Part B: SingleControllerHotLoop authored by target controller reports Oscillating without scaling to 0.
        cluster.custom_frames = Some(
            [10u64, 20, 30, 40]
                .into_iter()
                .enumerate()
                .map(|(i, ts)| ObservationFrame {
                    timestamp_secs: ts,
                    versions: BTreeMap::from([(
                        route_key.clone(),
                        ObjectVersionSample {
                            generation: Some(1),
                            resource_version: format!("{}", i + 1),
                            last_manager: Some("minkgw-controller".into()),
                            field_owners: BTreeMap::new(),
                        },
                    )]),
                })
                .collect(),
        );

        let osc_out =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("hot");
        assert_eq!(osc_out, ReconcileOutcome::RequeueAfterSecs(300));
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            1
        );
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Oscillating);
        assert_eq!(st.conditions[0].reason, "SingleControllerHotLoop");
        assert_eq!(
            st.last_assay.expect("last").recommended_action,
            Some(RemediationActionKind::None)
        );
    }

    #[test]
    fn assay_id_is_collision_free_and_bounded_under_63_chars() {
        let mut c1 = sample_cupel(AssayMode::Audit);
        c1.metadata.uid = Some("uid-1".into());
        c1.metadata.namespace = Some("a-b".into());
        c1.metadata.name = Some("c".into());

        let mut c2 = sample_cupel(AssayMode::Audit);
        c2.metadata.uid = Some("uid-1".into());
        c2.metadata.namespace = Some("a".into());
        c2.metadata.name = Some("b-c".into());

        let mut c_dot = sample_cupel(AssayMode::Audit);
        c_dot.metadata.uid = Some("uid-1".into());
        c_dot.metadata.namespace = Some("ns".into());
        c_dot.metadata.name = Some("my.cupel".into());

        let mut c_dash = sample_cupel(AssayMode::Audit);
        c_dash.metadata.uid = Some("uid-1".into());
        c_dash.metadata.namespace = Some("ns".into());
        c_dash.metadata.name = Some("my-cupel".into());

        let id1 = build_assay_id(&c1, "a-b", "c", 1, 1);
        let id2 = build_assay_id(&c2, "a", "b-c", 1, 1);
        assert_ne!(id1, id2);
        assert_ne!(
            build_assay_id(&c_dot, "ns", "my.cupel", 1, 1),
            build_assay_id(&c_dash, "ns", "my-cupel", 1, 1)
        );

        let long_id = build_assay_id(&c1, &"n".repeat(60), &"m".repeat(60), 123, 999);
        assert!(format!("cupeler-assay-{long_id}").len() <= 63);
    }

    #[test]
    fn post_remediation_waits_for_rollout_completion_and_quiet_period() {
        let mut cluster = setup_cluster(AssayMode::Remediate);
        cluster.now_secs = 1_000;
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
        let mut shadow = ClusterSnapshot::default();
        shadow.insert(StoredObject::new(
            svc_key.clone(),
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
        ));
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
            ..Default::default()
        };

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("bounce"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );

        // Simulate Deployment rollout still in flight: must NOT bounce again or start shadow.
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .rollout_pending = true;
        cluster.now_secs = 1_010;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("roll"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        let st1 = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st1.conditions[0].reason, "WaitingTargetRollout");
        assert_eq!(st1.remediation_attempts, 1);

        // Rollout completes, but quiet window (30s from t=1000) still has 15s left at t=1015.
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .rollout_pending = false;
        cluster.now_secs = 1_015;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("quiet"),
            ReconcileOutcome::RequeueAfterSecs(15)
        );
        let st2 = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st2.conditions[0].reason, "WaitingPostRemediationQuiet");
        assert_eq!(st2.remediation_attempts, 1);

        // Simulate bounced controller having created svc_key once quiet window completes at t=1030.
        cluster.objects.insert(StoredObject::new(
            svc_key,
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
        ));
        cluster.now_secs = 1_030;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("verify"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert_eq!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .expect("cpl")
                .status
                .expect("st")
                .phase,
            CupelPhase::Converged
        );
    }

    #[test]
    fn circuit_breaker_restores_replicas_on_delete_and_rearms_on_generation_bump() {
        let mut cluster = setup_cluster(AssayMode::Remediate);
        cluster.now_secs = 500;
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "war");
        {
            let w = cluster
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.write_war_active = true;
            w.contested_key = Some(svc_key);
        }

        let mut sandboxes = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cb"),
            ReconcileOutcome::AwaitChange
        );
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );

        // Subtest A: bump Cupel generation after write war cleared -> re-arms latch & restores 3 replicas.
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .write_war_active = false;
        let mut next_spec = sample_cupel(AssayMode::Remediate);
        next_spec.spec.schedule_interval_seconds = 600;
        cluster.upsert_cupel(next_spec);

        let rearm =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("rearm");
        assert_eq!(rearm, ReconcileOutcome::RequeueAfterSecs(30));
        let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w.replicas, 3);
        assert!(!w.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
        assert!(!w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION));

        // Subtest B: trigger write war again, circuit break, then delete Cupel -> restores 3 replicas!
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .write_war_active = true;
        cluster.now_secs = 600;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cb2"),
            ReconcileOutcome::AwaitChange
        );
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );

        cluster.request_delete_cupel("minkgw-system", "cpl");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("del"),
            ReconcileOutcome::AwaitChange
        );
        let w_after = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w_after.replicas, 3);
        assert!(!w_after.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
        assert!(!w_after.annotations.contains_key(DEFAULT_PAUSE_ANNOTATION));
    }

    #[test]
    fn scrub_enforces_preconditions_rbac_and_max_scrub_ops_blast_radius() {
        let mut cluster = setup_cluster(AssayMode::Remediate);
        let svc_gvr = GvrSelector::core("v1", "services");
        let k1 = ObjectKey::namespaced(svc_gvr.clone(), "infra", "orphan-1");
        let k2 = ObjectKey::namespaced(svc_gvr, "infra", "orphan-2");
        for (k, uid) in [(&k1, "uid-1"), (&k2, "uid-2")] {
            cluster.objects.insert(StoredObject::new(
                k.clone(),
                json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": k.name,
                        "namespace": "infra",
                        "uid": uid,
                        "resourceVersion": "10",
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
        }

        let mut cupel = sample_cupel(AssayMode::Remediate);
        cupel.spec.remediation.max_scrub_ops = 1;
        cluster.upsert_cupel(cupel);

        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cap");
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Diverged);
        assert_eq!(st.conditions[0].reason, "MaxScrubOpsExceeded");
        assert!(cluster.objects.get(&k1).is_some());
        assert!(cluster.objects.get(&k2).is_some());

        // Preconditions reject UID / RV mismatch, and RBAC rejects unauthorized Secret delete.
        let target_ref = sample_cupel(AssayMode::Remediate).spec.target_ref;
        assert!(matches!(
            cluster.delete_object(
                "minkgw-system",
                &target_ref,
                &k1,
                &ObjectPreconditions {
                    uid: Some("wrong-uid".into()),
                    resource_version: Some("10".into()),
                },
            ),
            Err(PortError::Conflict(_))
        ));
        let sec_key = ObjectKey::namespaced(GvrSelector::core("v1", "secrets"), "infra", "sec");
        assert!(matches!(
            cluster.delete_object(
                "minkgw-system",
                &target_ref,
                &sec_key,
                &ObjectPreconditions::default(),
            ),
            Err(PortError::Forbidden(_))
        ));
    }

    #[test]
    fn sandbox_failed_and_wildcard_rbac_empty_footprint_are_surfaced() {
        let mut cluster = setup_cluster(AssayMode::Audit);
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Failed {
                reason: "apiserver crashed".into(),
            }),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fail");
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Inconclusive);
        assert_eq!(st.conditions[0].reason, "SandboxFailed");
        assert_eq!(
            st.last_assay.expect("last").verdict,
            AssayVerdict::SandboxFailed
        );
        assert!(
            sandboxes
                .active_sandboxes("minkgw-system", "cpl")
                .is_empty()
        );

        // Wildcard RBAC producing empty footprint must record DiscoveryIncomplete and NOT Converged.
        let mut cluster_wc = setup_cluster(AssayMode::Audit);
        let mut cpl = sample_cupel(AssayMode::Audit);
        cpl.spec.status_strip.clear();
        cluster_wc.upsert_cupel(cpl);
        cluster_wc
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .info
            .rbac_rules = vec![RbacRule {
            api_groups: vec!["*".into()],
            resources: vec!["*".into()],
            verbs: vec!["*".into()],
            ..RbacRule::default()
        }];
        let mut sb_wc = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_wc, &mut sb_wc).expect("fin");
        let out_wc =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_wc, &mut sb_wc).expect("wc");
        assert_eq!(out_wc, ReconcileOutcome::AwaitChange);
        let st_wc = cluster_wc
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_wc.phase, CupelPhase::Inconclusive);
        assert_eq!(st_wc.conditions[0].reason, "DiscoveryIncomplete");
        assert!(
            st_wc
                .conditions
                .iter()
                .any(|c| c.type_ == "DiscoveryIncomplete" && c.status == "True")
        );
    }

    #[test]
    fn active_assay_poll_skips_prod_snapshot_and_status_conflict_keeps_sandbox() {
        struct NoSnapshotOnSettlingCluster(InMemoryCluster);
        impl ClusterPort for NoSnapshotOnSettlingCluster {
            fn now_secs(&self) -> u64 {
                self.0.now_secs()
            }
            fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
                self.0.get_cupel(ns, name)
            }
            fn patch_cupel_finalizers(
                &mut self,
                ns: &str,
                name: &str,
                rv: Option<&str>,
                fin: Vec<String>,
            ) -> Result<Cupel, PortError> {
                self.0.patch_cupel_finalizers(ns, name, rv, fin)
            }
            fn update_cupel_status(
                &mut self,
                ns: &str,
                name: &str,
                rv: Option<&str>,
                st: CupelStatus,
            ) -> Result<Cupel, PortError> {
                self.0.update_cupel_status(ns, name, rv, st)
            }
            fn inspect_target(
                &self,
                _ns: &str,
                _target_ref: &TargetRef,
            ) -> Result<ControllerTargetInfo, PortError> {
                panic!("inspect_target must NOT be called while activeAssay is settling");
            }
            fn target_workload_status(
                &self,
                ns: &str,
                target_ref: &TargetRef,
            ) -> Result<TargetWorkloadStatus, PortError> {
                self.0.target_workload_status(ns, target_ref)
            }
            fn observation_frames(
                &self,
                _ns: &str,
                _target_ref: &TargetRef,
                _footprint: &DiscoveredFootprint,
                _since_ts: Option<u64>,
            ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
                panic!("observation_frames must NOT be called while activeAssay is settling");
            }
            fn snapshot_cluster(
                &self,
                _footprint: &DiscoveredFootprint,
                _target_ns: &str,
            ) -> Result<ClusterSnapshot, PortError> {
                panic!("snapshot_cluster must NOT be called while activeAssay is settling");
            }
            fn apply_target_fence(
                &mut self,
                ns: &str,
                target_ref: &TargetRef,
                pause: &str,
                by: Option<&str>,
                plan: Option<&str>,
            ) -> Result<(), PortError> {
                self.0.apply_target_fence(ns, target_ref, pause, by, plan)
            }
            fn mark_target_scrub_completed(
                &mut self,
                ns: &str,
                target_ref: &TargetRef,
                by: Option<&str>,
            ) -> Result<(), PortError> {
                self.0.mark_target_scrub_completed(ns, target_ref, by)
            }
            fn unfence_and_restart_target(
                &mut self,
                ns: &str,
                target_ref: &TargetRef,
                pause: &str,
                by: Option<&str>,
                tok: &str,
            ) -> Result<(), PortError> {
                self.0
                    .unfence_and_restart_target(ns, target_ref, pause, by, tok)
            }
            fn bounce_target_pods(
                &mut self,
                ns: &str,
                target_ref: &TargetRef,
                tok: &str,
            ) -> Result<(), PortError> {
                self.0.bounce_target_pods(ns, target_ref, tok)
            }
            fn circuit_break_target(
                &mut self,
                ns: &str,
                target_ref: &TargetRef,
                pause: &str,
                owner: &str,
                gen_n: i64,
                scale_zero: bool,
            ) -> Result<(), PortError> {
                self.0
                    .circuit_break_target(ns, target_ref, pause, owner, gen_n, scale_zero)
            }
            fn clear_circuit_breaker(
                &mut self,
                ns: &str,
                target_ref: &TargetRef,
                pause: &str,
                owner: &str,
                tok: &str,
            ) -> Result<(), PortError> {
                self.0
                    .clear_circuit_breaker(ns, target_ref, pause, owner, tok)
            }
            fn delete_object(
                &mut self,
                target_ns: &str,
                target_ref: &TargetRef,
                key: &ObjectKey,
                pre: &ObjectPreconditions,
            ) -> Result<(), PortError> {
                self.0.delete_object(target_ns, target_ref, key, pre)
            }
            fn strip_object_status(
                &mut self,
                target_ns: &str,
                target_ref: &TargetRef,
                key: &ObjectKey,
                rules: &[StatusStripRule],
                pre: &ObjectPreconditions,
            ) -> Result<(), PortError> {
                self.0
                    .strip_object_status(target_ns, target_ref, key, rules, pre)
            }
        }

        let mut inner = setup_cluster(AssayMode::Audit);
        let mut sandboxes = InMemorySandboxBackend {
            start_settling: true,
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sandboxes).expect("boot"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );

        let mut fast_cluster = NoSnapshotOnSettlingCluster(inner);
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut fast_cluster, &mut sandboxes)
                .expect("fast poll"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );

        // Finished assay status conflict preserves sandbox for seamless retry without re-provisioning.
        let inner_done = setup_cluster(AssayMode::Audit);
        let mut conflict_cluster = FailOnceCluster {
            inner: inner_done,
            fail_target_read_once: false,
            fail_strip_once: false,
            fail_status_update_once: false,
        };
        let mut immediate_sandboxes = InMemorySandboxBackend::default();
        reconcile_cupel(
            "minkgw-system",
            "cpl",
            &mut conflict_cluster,
            &mut immediate_sandboxes,
        )
        .expect("fin");
        conflict_cluster.fail_status_update_once = true;
        assert!(matches!(
            reconcile_cupel(
                "minkgw-system",
                "cpl",
                &mut conflict_cluster,
                &mut immediate_sandboxes,
            ),
            Err(PortError::Conflict(_))
        ));
        assert_eq!(
            immediate_sandboxes
                .active_sandboxes("minkgw-system", "cpl")
                .len(),
            1
        );
        assert_eq!(immediate_sandboxes.total_provisioned, 1);

        assert_eq!(
            reconcile_cupel(
                "minkgw-system",
                "cpl",
                &mut conflict_cluster,
                &mut immediate_sandboxes,
            )
            .expect("retry succeeds"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert_eq!(immediate_sandboxes.total_provisioned, 1);
        assert!(
            immediate_sandboxes
                .active_sandboxes("minkgw-system", "cpl")
                .is_empty()
        );
    }

    #[test]
    fn stale_scrub_plan_conflict_aborts_restores_replicas_and_counts_attempt() {
        let mut cluster = setup_cluster(AssayMode::Remediate);
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("workload")
            .replicas = 3;

        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
        cluster.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "5"},
                "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
            }),
        ));

        let mut clean_shadow = ClusterSnapshot::default();
        clean_shadow.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
            }),
        ));
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
            ..Default::default()
        };

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );

        // Concurrent external mutation bumps resourceVersion from 5 to 6 before drive_active_fence executes.
        cluster.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "6"},
                "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
            }),
        ));

        let out =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("abort");
        assert_eq!(out, ReconcileOutcome::RequeueAfterSecs(300));
        let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w.replicas, 3);
        assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
        assert!(!w.annotations.contains_key(FENCE_PLAN_ANNOTATION));
        assert!(!w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION));

        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Diverged);
        assert_eq!(st.conditions[0].reason, "ScrubAbandoned");
        assert_eq!(st.remediation_attempts, 1);
        assert!(st.active_target_lock.is_none());
    }

    #[test]
    fn forbidden_scrub_prevented_pre_fence_and_aborted_post_fence() {
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let orphan_key = ObjectKey::namespaced(cm_gvr, "team-a", "orphan");

        // Part A: SA has create (can own children) but lacks delete -> caught pre-fence without scaling to 0.
        let mut cluster_a = setup_cluster(AssayMode::Remediate);
        {
            let w = cluster_a
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.info.rbac_rules = vec![
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..RbacRule::default()
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["configmaps".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into(), "create".into()],
                    ..RbacRule::default()
                },
            ];
        }
        cluster_a.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "orphan",
                    "namespace": "team-a",
                    "uid": "cm-orphan-1",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "TCPRoute",
                        "name": "gone",
                        "uid": "gone-uid",
                        "controller": true
                    }]
                }
            }),
        ));
        let mut sandboxes_a = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sandboxes_a).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sandboxes_a)
                .expect("precheck"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let wa = &cluster_a.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(wa.replicas, 3);
        assert!(!wa.annotations.contains_key(FENCED_BY_ANNOTATION));
        let st_a = cluster_a
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_a.phase, CupelPhase::Diverged);
        assert_eq!(st_a.conditions[0].reason, "ScrubUnauthorizedByTargetRbac");
        assert!(st_a.active_target_lock.is_none());

        // Part B: RBAC revoked after fence -> drive_active_fence catches Forbidden, unfences to 3, counts attempt.
        let mut cluster_b = setup_cluster(AssayMode::Remediate);
        {
            let w = cluster_b
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.info.rbac_rules = vec![
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..RbacRule::default()
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["configmaps".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "delete".into(),
                    ],
                    ..RbacRule::default()
                },
            ];
        }
        cluster_b.objects.insert(StoredObject::new(
            orphan_key,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "orphan",
                    "namespace": "team-a",
                    "uid": "cm-orphan-2",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "TCPRoute",
                        "name": "gone",
                        "uid": "gone-uid",
                        "controller": true
                    }]
                }
            }),
        ));
        let mut sandboxes_b = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sandboxes_b).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sandboxes_b)
                .expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        // Revoke delete RBAC after fencing.
        cluster_b
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .info
            .rbac_rules[1]
            .verbs
            .retain(|v| v != "delete");

        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sandboxes_b)
                .expect("abort"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let wb = &cluster_b.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(wb.replicas, 3);
        assert!(!wb.annotations.contains_key(FENCED_BY_ANNOTATION));
        let st_b = cluster_b
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_b.phase, CupelPhase::Diverged);
        assert_eq!(st_b.conditions[0].reason, "ScrubAbandoned");
        assert_eq!(st_b.remediation_attempts, 1);
        assert!(st_b.active_target_lock.is_none());
    }

    #[test]
    fn fence_waits_for_pod_termination_drain_before_scrubbing() {
        let rs_key = ObjectKey::namespaced(
            GvrSelector::new("apps", "v1", "replicasets"),
            "minkgw-system",
            "minkgw-rs-1",
        );
        let pod_key = ObjectKey::namespaced(
            GvrSelector::core("v1", "pods"),
            "minkgw-system",
            "minkgw-pod-terminating",
        );
        let orphan_key =
            ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");

        // Part A: Deployment reports status.replicas == 0 and terminatingReplicas == None,
        // while a terminating owned Pod still exists via ReplicaSet -> waits until both Pod
        // and terminatingReplicas drain before scrubbing.
        let mut cluster = setup_cluster(AssayMode::Remediate);
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .replicas = 3;
        cluster.objects.insert(StoredObject::new(
            rs_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "minkgw-rs-1",
                    "namespace": "minkgw-system",
                    "uid": "rs-uid-1",
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "minkgw-controller",
                        "uid": "deploy-uid-1",
                        "controller": true
                    }]
                }
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "minkgw-pod-terminating",
                    "namespace": "minkgw-system",
                    "uid": "pod-term-1",
                    "deletionTimestamp": "2026-12-14T12:00:00Z",
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "ReplicaSet",
                        "name": "minkgw-rs-1",
                        "uid": "rs-uid-1",
                        "controller": true
                    }]
                }
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leak",
                    "namespace": "infra",
                    "uid": "svc-leak-drain",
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
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );

        // Even though status.replicas == 0, live owned terminating Pod still exists -> wait!
        let st_check = cluster
            .target_workload_status(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
            )
            .expect("target status");
        assert_eq!(st_check.status_replicas, 0);
        assert_eq!(st_check.terminating_replicas, None);
        assert_eq!(st_check.live_owned_pods, Some(1));
        assert!(!st_check.are_pods_terminated());

        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes)
                .expect("drain-pod"),
            ReconcileOutcome::RequeueAfterSecs(2)
        );
        assert!(cluster.objects.get(&orphan_key).is_some());
        let st_drain = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_drain.phase, CupelPhase::Remediating);
        assert_eq!(st_drain.conditions[0].reason, "WaitingTargetFenceDrain");
        assert!(st_drain.active_target_lock.is_some());

        // Even if Pod disappears from list, terminatingReplicas == Some(1) still waits.
        cluster.objects.remove(&pod_key);
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .terminating_replicas = Some(1);
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes)
                .expect("drain-term"),
            ReconcileOutcome::RequeueAfterSecs(2)
        );
        assert!(cluster.objects.get(&orphan_key).is_some());

        // Both Pod and terminatingReplicas reach 0 -> scrub runs and unfences back to 3 replicas.
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .terminating_replicas = Some(0);
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("scrub"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        assert!(cluster.objects.get(&orphan_key).is_none());
        let w_after = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w_after.replicas, 3);
        assert!(!w_after.annotations.contains_key(FENCED_BY_ANNOTATION));

        // Part B: If a terminating Pod stalls past MAX_FENCE_DRAIN_WAIT_SECS, abort scrub & unfence.
        let mut cluster_to = setup_cluster(AssayMode::Remediate);
        cluster_to.now_secs = 1_000;
        {
            let w = cluster_to
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.terminating_replicas = Some(1);
        }
        cluster_to.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leak",
                    "namespace": "infra",
                    "uid": "svc-leak-timeout",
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
        let mut sb_to = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_to, &mut sb_to).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_to, &mut sb_to).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        cluster_to.now_secs += MAX_FENCE_DRAIN_WAIT_SECS;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_to, &mut sb_to).expect("timeout"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let w_to = &cluster_to.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w_to.replicas, 3);
        assert!(!w_to.annotations.contains_key(FENCED_BY_ANNOTATION));
        assert!(cluster_to.objects.get(&orphan_key).is_some());
        let st_to = cluster_to
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_to.phase, CupelPhase::Diverged);
        assert_eq!(st_to.conditions[0].reason, "ScrubAbandoned");
        assert_eq!(st_to.remediation_attempts, 1);
        assert!(st_to.active_target_lock.is_none());
    }

    #[test]
    fn target_edit_and_invalid_spec_while_locked_clean_up_original_target() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "war");

        // Part A: Invalid spec edit while circuit-broken releases original target lock before AwaitChange.
        let mut cluster_a = setup_cluster(AssayMode::Remediate);
        {
            let w = cluster_a
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.write_war_active = true;
            w.contested_key = Some(svc_key.clone());
        }
        let mut sb_a = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("cb"),
            ReconcileOutcome::AwaitChange
        );
        assert_eq!(
            cluster_a.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );

        let mut invalid = sample_cupel(AssayMode::Remediate);
        invalid.spec.status_strip[0].slice_path = vec!["status".into()];
        cluster_a.upsert_cupel(invalid);
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("invalid"),
            ReconcileOutcome::AwaitChange
        );
        let wa = &cluster_a.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(wa.replicas, 3);
        assert!(!wa.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
        let st_a = cluster_a
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_a.conditions[0].reason, "InvalidSpec");
        assert!(st_a.active_target_lock.is_none());

        // Part B: Retargeting to missing Deployment while circuit-broken releases original Deployment first.
        let mut cluster_b = setup_cluster(AssayMode::Remediate);
        {
            let w = cluster_b
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.write_war_active = true;
            w.contested_key = Some(svc_key);
        }
        let mut sb_b = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("cb"),
            ReconcileOutcome::AwaitChange
        );
        let mut retargeted = sample_cupel(AssayMode::Remediate);
        retargeted.spec.target_ref.name = "missing-controller".into();
        cluster_b.upsert_cupel(retargeted);
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("retarget"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let wb = &cluster_b.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(wb.replicas, 3);
        assert!(!wb.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
        let st_b = cluster_b
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_b.conditions[0].reason, "TargetNotFound");
        assert!(st_b.active_target_lock.is_none());
    }

    #[test]
    fn active_sandbox_invalidated_on_target_rollout_uid_change_and_status_noise_ignored() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");

        // Part A: Status + RV noise does NOT change SanitizedSeed::digest -> single sandbox converges!
        let mut cluster_a = setup_cluster(AssayMode::Audit);
        cluster_a.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "10", "generation": 1}
            }),
        ));
        let mut clean_shadow = ClusterSnapshot::default();
        clean_shadow.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "1", "generation": 1}
            }),
        ));
        let mut sb_a = InMemorySandboxBackend {
            start_settling: true,
            default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("boot"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );
        // Bump resourceVersion and managedFields only (inputs unchanged).
        cluster_a.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {
                    "name": "r",
                    "namespace": "apps",
                    "resourceVersion": "99",
                    "generation": 1,
                    "managedFields": [{"manager": "minkgw-controller", "fieldsV1": {"f:status": {}}}]
                }
            }),
        ));
        sb_a.advance_all();
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("conv"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert_eq!(sb_a.total_provisioned, 1);
        assert_eq!(
            cluster_a
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .expect("cpl")
                .status
                .expect("st")
                .phase,
            CupelPhase::Converged
        );

        // Part B & C: rollout_pending, UID change, and persistent seed change bound to MAX_SNAPSHOT_INVALIDATIONS.
        let mut cluster_b = setup_cluster(AssayMode::Audit);
        cluster_b.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "1", "generation": 1}
            }),
        ));
        let mut sb_b = InMemorySandboxBackend {
            start_settling: true,
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fin");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("boot1");

        // Invalidation 1: target rollout begins while sandbox settles -> must invalidate!
        cluster_b
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .rollout_pending = true;
        sb_b.advance_all();
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("inv1"),
            ReconcileOutcome::RequeueImmediate
        );
        let st1 = cluster_b
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st1.snapshot_invalidation_count, 1);
        assert!(
            st1.conditions
                .iter()
                .any(|c| c.type_ == "SnapshotChanged" && c.reason == "SnapshotInvalidated")
        );

        // Invalidation 2: rollout completes, boot sandbox 2, then target UID rotates.
        cluster_b
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .rollout_pending = false;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("boot2"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );
        cluster_b
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .uid = "deploy-uid-2".into();
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("inv2"),
            ReconcileOutcome::RequeueImmediate
        );

        // Invalidation 3: boot sandbox 3, mutate seed input -> hits MAX_SNAPSHOT_INVALIDATIONS and backs off.
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("boot3"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );
        cluster_b.objects.insert(StoredObject::new(
            route_key,
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "2", "generation": 2}
            }),
        ));
        sb_b.advance_all();
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("limit"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st_lim = cluster_b
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_lim.phase, CupelPhase::Inconclusive);
        assert_eq!(
            st_lim.last_assay.expect("last").verdict,
            AssayVerdict::Inconclusive
        );
        assert_eq!(
            st_lim.conditions[0].reason,
            "SnapshotInvalidationLimitReached"
        );
        assert_eq!(st_lim.snapshot_invalidation_count, 0);
        assert!(st_lim.next_assay_at_secs.is_some());
    }

    #[test]
    fn status_conflict_on_run_two_preserves_run_sequence() {
        let mut inner = setup_cluster(AssayMode::Audit);
        inner.now_secs = 1_000;
        let mut cluster = FailOnceCluster {
            inner,
            fail_target_read_once: false,
            fail_strip_once: false,
            fail_status_update_once: false,
        };
        let mut sandboxes = InMemorySandboxBackend::default();

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("run1"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );

        cluster.inner.now_secs = 1_300;
        cluster.fail_status_update_once = true;
        assert!(matches!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes),
            Err(PortError::Conflict(_))
        ));
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("run2"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.assay_run_counter, 2);
        assert!(st.last_assay.expect("last").assay_id.ends_with("-g1-r2"));
    }

    #[test]
    fn missing_seed_namespace_surfaces_sandbox_failed_verdict() {
        let mut cluster = setup_cluster(AssayMode::Audit);
        let route_key = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
            "apps",
            "r",
        );
        cluster.objects.insert(StoredObject::new(
            route_key,
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-1", "generation": 1}
            }),
        ));
        cluster.unseedable_namespaces = BTreeSet::from(["apps".into()]);

        let mut sandboxes = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes)
                .expect("sandbox_failed"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Inconclusive);
        assert_eq!(st.conditions[0].reason, "SandboxFailed");
        assert_eq!(
            st.last_assay.expect("last").verdict,
            AssayVerdict::SandboxFailed
        );
        assert!(st.next_assay_at_secs.is_some());
    }

    #[test]
    fn mode_switch_or_generation_change_during_fence_drain_cancels_scrub_and_restores_replicas() {
        let orphan_key =
            ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");

        // Part A: Switch to Audit while old pod is draining -> restores 3 replicas WITHOUT deleting Service.
        let mut cluster_a = setup_cluster(AssayMode::Remediate);
        cluster_a.now_secs = 1_000;
        {
            let w = cluster_a
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.terminating_replicas = Some(1);
        }
        cluster_a.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leak",
                    "namespace": "infra",
                    "uid": "svc-cancel-a",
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
        let mut sb_a = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("drain"),
            ReconcileOutcome::RequeueAfterSecs(2)
        );

        let audit_cpl = sample_cupel(AssayMode::Audit);
        cluster_a.upsert_cupel(audit_cpl);
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("cancel"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        let wa = &cluster_a.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(wa.replicas, 3);
        assert!(!wa.annotations.contains_key(FENCED_BY_ANNOTATION));
        assert!(!wa.annotations.contains_key(FENCE_PLAN_ANNOTATION));
        assert!(cluster_a.objects.get(&orphan_key).is_some());
        let st_a = cluster_a
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_a.phase, CupelPhase::WaitingProdQuiescent);
        assert_eq!(st_a.conditions[0].reason, "FenceCancelled");
        assert!(st_a.active_target_lock.is_none());

        // Part B: Spec generation advance in Remediate while draining also cancels obsolete scrub.
        let mut cluster_b = setup_cluster(AssayMode::Remediate);
        cluster_b.now_secs = 2_000;
        {
            let w = cluster_b
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.terminating_replicas = Some(1);
        }
        cluster_b.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leak",
                    "namespace": "infra",
                    "uid": "svc-cancel-b",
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
        let mut sb_b = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fin");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fence");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("drain");

        let mut updated = sample_cupel(AssayMode::Remediate);
        updated.spec.schedule_interval_seconds = 600;
        cluster_b.upsert_cupel(updated);
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("cancel-gen"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        let wb = &cluster_b.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(wb.replicas, 3);
        assert!(cluster_b.objects.get(&orphan_key).is_some());
    }

    #[test]
    fn circuit_breaker_persists_lock_ahead_of_scale_down_and_recovers_after_status_conflict() {
        struct BreakerFaultCluster {
            inner: InMemoryCluster,
            fail_phase_status_once: Option<CupelPhase>,
            fail_circuit_break_once: bool,
        }
        impl ClusterPort for BreakerFaultCluster {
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
                if self.fail_phase_status_once == Some(status.phase) {
                    self.fail_phase_status_once = None;
                    return Err(PortError::Conflict("injected post-break conflict".into()));
                }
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
            ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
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
                self.inner.apply_target_fence(
                    ns,
                    target_ref,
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
                if self.fail_circuit_break_once {
                    self.fail_circuit_break_once = false;
                    return Err(PortError::Transport("injected breaker RPC error".into()));
                }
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
                self.inner
                    .strip_object_status(target_ns, target_ref, key, rules, preconditions)
            }
        }

        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "war");
        let mut inner = setup_cluster(AssayMode::Remediate);
        {
            let w = inner
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.write_war_active = true;
            w.contested_key = Some(svc_key.clone());
        }
        let mut cluster = BreakerFaultCluster {
            inner,
            fail_phase_status_once: Some(CupelPhase::CircuitBroken),
            fail_circuit_break_once: false,
        };
        let mut sb = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");

        // Post-break status write conflicts, but write-ahead activeTargetLock ALREADY persisted.
        assert!(matches!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb),
            Err(PortError::Conflict(_))
        ));
        assert_eq!(
            cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );
        let st_mid = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert!(st_mid.active_target_lock.is_some());

        // Retarget to missing Deployment and immediately delete Cupel -> original target restores to 3 replicas!
        let mut missing_target = sample_cupel(AssayMode::Remediate);
        missing_target.spec.target_ref.name = "missing-controller".into();
        cluster.inner.upsert_cupel(missing_target);
        cluster.inner.request_delete_cupel("minkgw-system", "cpl");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("finalize"),
            ReconcileOutcome::AwaitChange
        );
        assert!(
            cluster
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .is_none()
        );
        let w_restored =
            &cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w_restored.replicas, 3);
        assert!(
            !w_restored
                .annotations
                .contains_key(CIRCUIT_BROKEN_ANNOTATION)
        );

        // Also test transient circuit_break_target failure retries from Remediating cleanly.
        let mut inner2 = setup_cluster(AssayMode::Remediate);
        {
            let w = inner2
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.write_war_active = true;
            w.contested_key = Some(svc_key);
        }
        let mut cluster2 = BreakerFaultCluster {
            inner: inner2,
            fail_phase_status_once: None,
            fail_circuit_break_once: true,
        };
        let mut sb2 = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("fin");
        assert!(matches!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2),
            Err(PortError::Transport(_))
        ));
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("retry-cb"),
            ReconcileOutcome::AwaitChange
        );
        let st2 = cluster2
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st2.phase, CupelPhase::CircuitBroken);
        assert_eq!(
            cluster2.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())]
                .replicas,
            0
        );
    }

    #[test]
    fn sibling_audit_cupel_recovers_after_breaker_owner_deletes_latch() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "war");
        let mut cluster = setup_cluster(AssayMode::Remediate);
        cluster.now_secs = 100;
        {
            let w = cluster
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.write_war_active = true;
            w.contested_key = Some(svc_key);
        }
        let mut audit_b = sample_cupel(AssayMode::Audit);
        audit_b.metadata.name = Some("cpl-b".into());
        cluster.upsert_cupel(audit_b);
        let mut sb = InMemorySandboxBackend::default();

        // Owner Cupel A (`cpl`) trips the circuit breaker.
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin-a");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("cb-a"),
            ReconcileOutcome::AwaitChange
        );
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );

        // Sibling Audit Cupel B observes CircuitBroken without claiming A's target lock.
        reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("fin-b");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("obs-b"),
            ReconcileOutcome::AwaitChange
        );
        let st_b1 = cluster
            .get_cupel("minkgw-system", "cpl-b")
            .expect("get")
            .expect("b")
            .status
            .expect("st");
        assert_eq!(st_b1.phase, CupelPhase::CircuitBroken);
        assert!(st_b1.active_target_lock.is_none());

        // Resolve write war & delete owner Cupel A -> Deployment returns to 3 replicas with no latch.
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .write_war_active = false;
        cluster.request_delete_cupel("minkgw-system", "cpl");
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("del-a");
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            3
        );

        // After 500s, B reconciles, exits CircuitBroken, re-assays cleanly, and converges!
        cluster.now_secs += 500;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("reassess-b"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st_b2 = cluster
            .get_cupel("minkgw-system", "cpl-b")
            .expect("get")
            .expect("b")
            .status
            .expect("st");
        assert_eq!(st_b2.phase, CupelPhase::Converged);
        assert!(st_b2.active_target_lock.is_none());
    }

    #[test]
    fn kubebuilder_default_manager_and_comanaged_pod_labels_classify_accurately() {
        struct KubebuilderShadowBackend(InMemorySandboxBackend);
        impl SandboxBackend for KubebuilderShadowBackend {
            fn ensure_sandbox(
                &mut self,
                req: SandboxRequest,
            ) -> Result<
                cupeler_sandbox::backend::ActiveSandboxInfo,
                cupeler_sandbox::backend::SandboxError,
            > {
                let myapp_key = ObjectKey::namespaced(
                    GvrSelector::new("example.io", "v1", "myapps"),
                    "apps",
                    "web",
                );
                let dep_key = ObjectKey::namespaced(
                    GvrSelector::new("apps", "v1", "deployments"),
                    "apps",
                    "web-dep",
                );
                let pod_key =
                    ObjectKey::namespaced(GvrSelector::core("v1", "pods"), "apps", "web-dep-pod");
                let mut shadow = ClusterSnapshot {
                    objects: req.seed.objects.clone(),
                };
                if let Some(myapp) = req.seed.objects.get(&myapp_key) {
                    let uid = myapp.uid().unwrap_or("myapp-1");
                    shadow.insert(StoredObject::new(
                        dep_key,
                        json!({
                            "apiVersion": "apps/v1",
                            "kind": "Deployment",
                            "metadata": {
                                "name": "web-dep",
                                "namespace": "apps",
                                "uid": "shadow-dep-1",
                                "ownerReferences": [{
                                    "apiVersion": "example.io/v1",
                                    "kind": "MyApp",
                                    "name": "web",
                                    "uid": uid,
                                    "controller": true
                                }],
                                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                            },
                            "spec": {"replicas": 1}
                        }),
                    ));
                }
                if let Some(mut pod) = shadow.get(&pod_key).cloned() {
                    if let Some(meta) = pod.raw.get_mut("metadata").and_then(|m| m.as_object_mut())
                    {
                        let labels = meta
                            .entry("labels")
                            .or_insert_with(|| json!({}))
                            .as_object_mut()
                            .expect("labels map");
                        labels.insert("role".into(), json!("worker"));
                        let mfs = meta
                            .entry("managedFields")
                            .or_insert_with(|| json!([]))
                            .as_array_mut()
                            .expect("managedFields array");
                        mfs.push(json!({
                            "manager": "manager",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:role": {}}}}
                        }));
                    }
                    shadow.insert(pod);
                }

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
                self.0.entries.insert(
                    req.assay_id,
                    cupeler_sandbox::backend::InMemorySandboxEntry {
                        info: info.clone(),
                        boot_seed: Arc::clone(&req.seed),
                        target_status: ShadowPollStatus::Quiescent(shadow),
                        settling: false,
                    },
                );
                Ok(info)
            }

            fn poll_sandbox(
                &self,
                assay_id: &str,
            ) -> Result<ShadowPollStatus, cupeler_sandbox::backend::SandboxError> {
                self.0.poll_sandbox(assay_id)
            }

            fn teardown_sandbox(
                &mut self,
                assay_id: &str,
            ) -> Result<(), cupeler_sandbox::backend::SandboxError> {
                self.0.teardown_sandbox(assay_id)
            }

            fn active_sandboxes(
                &self,
                cupel_ns: &str,
                cupel_name: &str,
            ) -> Vec<cupeler_sandbox::backend::ActiveSandboxInfo> {
                self.0.active_sandboxes(cupel_ns, cupel_name)
            }

            fn boot_seed(&self, assay_id: &str) -> Option<Arc<SanitizedSeed>> {
                self.0.boot_seed(assay_id)
            }
        }

        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");
        let pod_gvr = GvrSelector::core("v1", "pods");
        let cm_gvr = GvrSelector::core("v1", "configmaps");

        let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");
        let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");
        let helm_cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "web-helm-cm");
        let stale_cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "web-stale-cm");
        let orphan_cm_key = ObjectKey::namespaced(cm_gvr, "apps", "gone-orphan-cm");
        let rs_key = ObjectKey::namespaced(rs_gvr, "apps", "web-dep-rs");
        let pod_key = ObjectKey::namespaced(pod_gvr, "apps", "web-dep-pod");

        let mut cluster = InMemoryCluster::default();
        let mut cpl = sample_cupel(AssayMode::Audit);
        cpl.metadata.namespace = Some("apps".into());
        cpl.spec.target_ref.name = "myapp-controller-manager".into();
        cpl.spec.status_strip.clear();
        cluster.upsert_cupel(cpl);
        cluster.workloads.insert(
            ("apps".into(), "myapp-controller-manager".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo {
                    deployment_name: "myapp-controller-manager".into(),
                    namespace: "apps".into(),
                    service_account: "myapp-controller-manager".into(),
                    container_name: "manager".into(),
                    served_versions: BTreeMap::from([(
                        ("example.io".into(), "myapps".into()),
                        "v1".into(),
                    )]),
                    rbac_rules: vec![
                        RbacRule {
                            api_groups: vec!["authentication.k8s.io".into()],
                            resources: vec!["tokenreviews".into()],
                            verbs: vec!["create".into()],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["authorization.k8s.io".into()],
                            resources: vec!["subjectaccessreviews".into()],
                            verbs: vec!["create".into()],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["scheduling.k8s.io".into()],
                            resources: vec!["priorityclasses".into()],
                            verbs: vec!["get".into(), "list".into(), "watch".into()],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["example.io".into()],
                            resources: vec!["myapps".into()],
                            verbs: vec!["get".into(), "list".into(), "watch".into()],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["apps".into()],
                            resources: vec!["deployments".into()],
                            verbs: vec![
                                "get".into(),
                                "list".into(),
                                "watch".into(),
                                "create".into(),
                                "delete".into(),
                            ],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["apps".into()],
                            resources: vec!["replicasets".into()],
                            verbs: vec!["get".into(), "list".into(), "watch".into()],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["".into()],
                            resources: vec!["pods".into(), "configmaps".into()],
                            verbs: vec![
                                "get".into(),
                                "list".into(),
                                "watch".into(),
                                "create".into(),
                                "patch".into(),
                                "delete".into(),
                            ],
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                uid: "myapp-deploy-uid".into(),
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
            },
        );
        cluster.objects.insert(StoredObject::new(
            myapp_key,
            json!({"apiVersion": "example.io/v1", "kind": "MyApp", "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1"}}),
        ));
        cluster.objects.insert(StoredObject::new(
            dep_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps",
                    "uid": "dep-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"replicas": 1}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            helm_cm_key,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "web-helm-cm",
                    "namespace": "apps",
                    "uid": "cm-helm-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "helm", "fieldsV1": {"f:data": {}}}]
                },
                "data": {"helm": "keep"}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            stale_cm_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "web-stale-cm",
                    "namespace": "apps",
                    "uid": "cm-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {}}}]
                },
                "data": {"k": "v"}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            orphan_cm_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "gone-orphan-cm",
                    "namespace": "apps",
                    "uid": "cm-2",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "gone", "uid": "deleted-myapp", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {}}}]
                },
                "data": {"k": "orphan"}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            rs_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "web-dep-rs",
                    "namespace": "apps",
                    "uid": "rs-1",
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web-dep", "uid": "dep-1", "controller": true}],
                    "managedFields": [{"manager": "kube-controller-manager"}]
                }
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            pod_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-dep-pod",
                    "namespace": "apps",
                    "uid": "pod-1",
                    "labels": {"pod-template-hash": "abc", "role": "worker"},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-dep-rs", "uid": "rs-1", "controller": true}],
                    "managedFields": [
                        {"manager": "kube-controller-manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:pod-template-hash": {}}}}},
                        {"manager": "manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:role": {}}}}}
                    ]
                }
            }),
        ));

        let mut sb = KubebuilderShadowBackend(InMemorySandboxBackend::default());
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");

        // Pass 1 learns "manager" and triggers 1-pass refinement because preserving the helm-managed
        // ConfigMap as an input changes the sanitized seed.
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("refine"),
            ReconcileOutcome::RequeueImmediate
        );
        let st_refining = cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_refining.conditions[0].reason, "RefiningFieldManagers");
        assert_eq!(
            st_refining.observed_field_managers,
            vec!["manager".to_string()]
        );
        assert_eq!(
            st_refining.observed_managers_target_uid.as_deref(),
            Some("myapp-deploy-uid")
        );
        assert_eq!(st_refining.observed_managers_target_generation, Some(1));

        // Pass 2 completes with confirmed "manager", preserves helm ConfigMap and Pod, and catches ONLY the 2 ConfigMaps!
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("assay"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st = cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Diverged);
        assert!(!st.discovery_has_unversioned_crd);
        assert_eq!(st.observed_field_managers, vec!["manager".to_string()]);
        assert_eq!(
            st.observed_managers_target_uid.as_deref(),
            Some("myapp-deploy-uid")
        );
        assert_eq!(st.observed_managers_target_generation, Some(1));
        let summary = st.last_assay.expect("summary");
        let diverged_keys: BTreeSet<ObjectKey> =
            summary.divergences.iter().map(|d| d.key.clone()).collect();
        assert_eq!(diverged_keys, BTreeSet::from([stale_cm_key, orphan_cm_key]));
        assert!(!diverged_keys.contains(&pod_key));
    }

    #[test]
    fn concurrent_cupels_enforce_fence_and_breaker_mutual_exclusion_and_reassess_after_release() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let svc_gvr = GvrSelector::core("v1", "services");
        let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
        let orphan_key = ObjectKey::namespaced(svc_gvr, "infra", "leaked");

        let mut cluster = setup_cluster(AssayMode::Remediate);
        cluster.now_secs = 200;
        {
            let w = cluster
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            w.replicas = 3;
            w.fence_drain_pending = true;
        }
        cluster.objects.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "5"},
                "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leaked",
                    "namespace": "infra",
                    "uid": "svc-leaked-1",
                    "resourceVersion": "7",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "TCPRoute",
                        "name": "deleted-route",
                        "uid": "gone-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let mut clean_shadow = ClusterSnapshot::default();
        clean_shadow.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
            }),
        ));
        let mut sb = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
            ..Default::default()
        };

        // Cupel A places a scrub fence and stays mid-drain (fence_drain_pending = true).
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin-a");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fence-a"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())]
                .annotations
                .get(FENCED_BY_ANNOTATION)
                .map(String::as_str),
            Some("minkgw-system/cpl")
        );

        // Concurrent Cupel B sees recent write-war frames while A holds the fence:
        // B must wait cleanly instead of also setting circuit-broken-by=B.
        let war_frames: Vec<cupeler_core::quiescence::ObservationFrame> = [0u64, 1, 2, 3]
            .into_iter()
            .map(|offset| {
                let mgr = if offset % 2 == 0 {
                    "minkgw-controller"
                } else {
                    "rival-controller"
                };
                cupeler_core::quiescence::ObservationFrame {
                    timestamp_secs: 200 + offset,
                    versions: BTreeMap::from([(
                        route_key.clone(),
                        cupeler_core::quiescence::ObjectVersionSample {
                            generation: Some(1),
                            resource_version: format!("{}", 50 + offset),
                            last_manager: Some(mgr.into()),
                            field_owners: BTreeMap::from([("f:spec".into(), mgr.into())]),
                        },
                    )]),
                }
            })
            .collect();
        cluster.custom_frames = Some(war_frames.clone());

        let mut cupel_b = sample_cupel(AssayMode::Remediate);
        cupel_b.metadata.name = Some("cpl-b".into());
        cluster.upsert_cupel(cupel_b);
        reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("fin-b");
        let b_wait =
            reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("wait-b");
        assert_eq!(b_wait, ReconcileOutcome::RequeueAfterSecs(30));

        let st_b_wait = cluster
            .get_cupel("minkgw-system", "cpl-b")
            .expect("get")
            .expect("b")
            .status
            .expect("st");
        assert_eq!(st_b_wait.phase, CupelPhase::WaitingProdQuiescent);
        assert_eq!(st_b_wait.conditions[0].reason, "WaitingSiblingFenceRelease");
        assert!(st_b_wait.active_target_lock.is_none());

        let w_mid = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(
            w_mid
                .annotations
                .get(FENCED_BY_ANNOTATION)
                .map(String::as_str),
            Some("minkgw-system/cpl")
        );
        assert!(!w_mid.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
        assert!(!w_mid.annotations.contains_key(CIRCUIT_BROKEN_BY_ANNOTATION));

        // Direct Conflict during a concurrent race between status read and breaker/fence write
        // also tears down lock cleanly and enters WaitingSiblingTargetControl.
        struct ConcurrentConflictCluster {
            inner: InMemoryCluster,
            conflict_breaker: bool,
        }
        impl ClusterPort for ConcurrentConflictCluster {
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
                rv: Option<&str>,
                fin: Vec<String>,
            ) -> Result<Cupel, PortError> {
                self.inner.patch_cupel_finalizers(ns, name, rv, fin)
            }
            fn update_cupel_status(
                &mut self,
                ns: &str,
                name: &str,
                rv: Option<&str>,
                st: CupelStatus,
            ) -> Result<Cupel, PortError> {
                self.inner.update_cupel_status(ns, name, rv, st)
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
                fp: &DiscoveredFootprint,
                since: Option<u64>,
            ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
                self.inner.observation_frames(ns, target_ref, fp, since)
            }
            fn snapshot_cluster(
                &self,
                fp: &DiscoveredFootprint,
                target_ns: &str,
            ) -> Result<ClusterSnapshot, PortError> {
                self.inner.snapshot_cluster(fp, target_ns)
            }
            fn apply_target_fence(
                &mut self,
                ns: &str,
                tr: &TargetRef,
                pause: &str,
                by: Option<&str>,
                plan: Option<&str>,
            ) -> Result<(), PortError> {
                self.inner.apply_target_fence(ns, tr, pause, by, plan)
            }
            fn mark_target_scrub_completed(
                &mut self,
                ns: &str,
                tr: &TargetRef,
                by: Option<&str>,
            ) -> Result<(), PortError> {
                self.inner.mark_target_scrub_completed(ns, tr, by)
            }
            fn unfence_and_restart_target(
                &mut self,
                ns: &str,
                tr: &TargetRef,
                pause: &str,
                by: Option<&str>,
                tok: &str,
            ) -> Result<(), PortError> {
                self.inner
                    .unfence_and_restart_target(ns, tr, pause, by, tok)
            }
            fn bounce_target_pods(
                &mut self,
                ns: &str,
                tr: &TargetRef,
                tok: &str,
            ) -> Result<(), PortError> {
                self.inner.bounce_target_pods(ns, tr, tok)
            }
            fn circuit_break_target(
                &mut self,
                ns: &str,
                tr: &TargetRef,
                pause: &str,
                owner: &str,
                gen_n: i64,
                scale: bool,
            ) -> Result<(), PortError> {
                if self.conflict_breaker {
                    return Err(PortError::Conflict(
                        "concurrent sibling acquired fence".into(),
                    ));
                }
                self.inner
                    .circuit_break_target(ns, tr, pause, owner, gen_n, scale)
            }
            fn clear_circuit_breaker(
                &mut self,
                ns: &str,
                tr: &TargetRef,
                pause: &str,
                owner: &str,
                tok: &str,
            ) -> Result<(), PortError> {
                self.inner.clear_circuit_breaker(ns, tr, pause, owner, tok)
            }
            fn delete_object(
                &mut self,
                target_ns: &str,
                tr: &TargetRef,
                key: &ObjectKey,
                pre: &ObjectPreconditions,
            ) -> Result<(), PortError> {
                self.inner.delete_object(target_ns, tr, key, pre)
            }
            fn strip_object_status(
                &mut self,
                target_ns: &str,
                tr: &TargetRef,
                key: &ObjectKey,
                rules: &[StatusStripRule],
                pre: &ObjectPreconditions,
            ) -> Result<(), PortError> {
                self.inner
                    .strip_object_status(target_ns, tr, key, rules, pre)
            }
        }

        let mut race_cluster = ConcurrentConflictCluster {
            inner: setup_cluster(AssayMode::Remediate),
            conflict_breaker: true,
        };
        race_cluster.inner.now_secs = 200;
        race_cluster.inner.custom_frames = Some(war_frames.clone());
        reconcile_cupel("minkgw-system", "cpl", &mut race_cluster, &mut sb).expect("fin-race");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut race_cluster, &mut sb).expect("race"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        let st_race = race_cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("c")
            .status
            .expect("st");
        assert_eq!(st_race.phase, CupelPhase::WaitingProdQuiescent);
        assert_eq!(st_race.conditions[0].reason, "WaitingSiblingTargetControl");
        assert!(st_race.active_target_lock.is_none());

        // Drain completes -> Cupel A scrubs cleanly and unfences target back to 3 replicas.
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .fence_drain_pending = false;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("scrub-a"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        assert!(cluster.objects.get(&orphan_key).is_none());
        let w_after_a = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w_after_a.replicas, 3);
        assert!(!w_after_a.annotations.contains_key(FENCED_BY_ANNOTATION));

        // After A releases its fence, B reassesses the write war and acquires circuit-breaker cleanly.
        cluster.custom_frames = Some(
            [0u64, 1, 2, 3]
                .into_iter()
                .map(|offset| {
                    let mgr = if offset % 2 == 0 {
                        "minkgw-controller"
                    } else {
                        "rival-controller"
                    };
                    cupeler_core::quiescence::ObservationFrame {
                        timestamp_secs: 250 + offset,
                        versions: BTreeMap::from([(
                            route_key.clone(),
                            cupeler_core::quiescence::ObjectVersionSample {
                                generation: Some(1),
                                resource_version: format!("{}", 60 + offset),
                                last_manager: Some(mgr.into()),
                                field_owners: BTreeMap::from([("f:spec".into(), mgr.into())]),
                            },
                        )]),
                    }
                })
                .collect(),
        );
        cluster.now_secs = 260;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("break-b"),
            ReconcileOutcome::AwaitChange
        );
        let w_after_b = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w_after_b.replicas, 0);
        assert_eq!(
            w_after_b
                .annotations
                .get(CIRCUIT_BROKEN_BY_ANNOTATION)
                .map(String::as_str),
            Some("minkgw-system/cpl-b")
        );
        assert_eq!(
            w_after_b
                .annotations
                .get(PRE_FENCE_REPLICAS_ANNOTATION)
                .map(String::as_str),
            Some("3")
        );
    }

    #[test]
    fn surge_rollout_blocks_assay_until_old_replicaset_scales_down() {
        let mut cluster = setup_cluster(AssayMode::Audit);
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .surge_replicas = 1;
        let mut sb = InMemorySandboxBackend::default();

        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("surge-wait"),
            ReconcileOutcome::RequeueAfterSecs(30)
        );
        assert_eq!(sb.total_provisioned, 0);
        let st_wait = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("c")
            .status
            .expect("st");
        assert_eq!(st_wait.phase, CupelPhase::WaitingProdQuiescent);
        assert_eq!(st_wait.conditions[0].reason, "WaitingTargetRollout");

        // Old ReplicaSet scales down (`status.replicas == spec.replicas`): assay proceeds and converges.
        cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .surge_replicas = 0;
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("converge"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        assert_eq!(sb.total_provisioned, 1);
        let st_done = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("c")
            .status
            .expect("st");
        assert_eq!(st_done.phase, CupelPhase::Converged);
    }

    #[test]
    fn shared_kubebuilder_manager_preserves_root_input_spec_and_foreign_operator_configmap_in_remediate()
     {
        struct SpecDrivenKubebuilderBackend(InMemorySandboxBackend);
        impl SandboxBackend for SpecDrivenKubebuilderBackend {
            fn ensure_sandbox(
                &mut self,
                req: SandboxRequest,
            ) -> Result<
                cupeler_sandbox::backend::ActiveSandboxInfo,
                cupeler_sandbox::backend::SandboxError,
            > {
                let myapp_key = ObjectKey::namespaced(
                    GvrSelector::new("example.io", "v1", "myapps"),
                    "apps",
                    "platform-app",
                );
                let dep_key = ObjectKey::namespaced(
                    GvrSelector::new("apps", "v1", "deployments"),
                    "apps",
                    "platform-app-dep",
                );
                let mut shadow = ClusterSnapshot {
                    objects: req.seed.objects.clone(),
                };
                if let Some(myapp) = req.seed.objects.get(&myapp_key)
                    && let Some(replicas) =
                        myapp.raw.pointer("/spec/replicas").and_then(|v| v.as_i64())
                {
                    let uid = myapp.uid().unwrap_or("myapp-1");
                    shadow.insert(StoredObject::new(
                        dep_key,
                        json!({
                            "apiVersion": "apps/v1",
                            "kind": "Deployment",
                            "metadata": {
                                "name": "platform-app-dep",
                                "namespace": "apps",
                                "uid": "shadow-dep-1",
                                "ownerReferences": [{
                                    "apiVersion": "example.io/v1",
                                    "kind": "MyApp",
                                    "name": "platform-app",
                                    "uid": uid,
                                    "controller": true
                                }],
                                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}}]
                            },
                            "spec": {"replicas": replicas}
                        }),
                    ));
                }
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
                self.0.total_provisioned = self.0.total_provisioned.saturating_add(1);
                self.0.entries.insert(
                    req.assay_id,
                    cupeler_sandbox::backend::InMemorySandboxEntry {
                        info: info.clone(),
                        boot_seed: Arc::clone(&req.seed),
                        target_status: ShadowPollStatus::Quiescent(shadow),
                        settling: false,
                    },
                );
                Ok(info)
            }

            fn poll_sandbox(
                &self,
                assay_id: &str,
            ) -> Result<ShadowPollStatus, cupeler_sandbox::backend::SandboxError> {
                self.0.poll_sandbox(assay_id)
            }

            fn teardown_sandbox(
                &mut self,
                assay_id: &str,
            ) -> Result<(), cupeler_sandbox::backend::SandboxError> {
                self.0.teardown_sandbox(assay_id)
            }

            fn active_sandboxes(
                &self,
                cupel_ns: &str,
                cupel_name: &str,
            ) -> Vec<cupeler_sandbox::backend::ActiveSandboxInfo> {
                self.0.active_sandboxes(cupel_ns, cupel_name)
            }

            fn boot_seed(&self, assay_id: &str) -> Option<Arc<SanitizedSeed>> {
                self.0.boot_seed(assay_id)
            }
        }

        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let cm_gvr = GvrSelector::core("v1", "configmaps");

        let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "platform-app");
        let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "platform-app-dep");
        let other_owner_key = ObjectKey::namespaced(
            GvrSelector::new("other.io", "v1", "otherapps"),
            "team-b",
            "other-app",
        );
        let foreign_cm_key = ObjectKey::namespaced(cm_gvr, "team-b", "other-cm");

        let mut cluster = InMemoryCluster::default();
        let mut cpl = sample_cupel(AssayMode::Remediate);
        cpl.metadata.namespace = Some("apps".into());
        cpl.spec.target_ref.name = "myapp-controller-manager".into();
        cpl.spec.status_strip.clear();
        cluster.upsert_cupel(cpl);
        cluster.workloads.insert(
            ("apps".into(), "myapp-controller-manager".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo {
                    deployment_name: "myapp-controller-manager".into(),
                    namespace: "apps".into(),
                    service_account: "myapp-controller-manager".into(),
                    container_name: "manager".into(),
                    served_versions: BTreeMap::from([(
                        ("example.io".into(), "myapps".into()),
                        "v1".into(),
                    )]),
                    rbac_rules: vec![
                        RbacRule {
                            api_groups: vec!["example.io".into()],
                            resources: vec!["myapps".into()],
                            verbs: vec![
                                "get".into(),
                                "list".into(),
                                "watch".into(),
                                "update".into(),
                                "patch".into(),
                            ],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["apps".into()],
                            resources: vec!["deployments".into()],
                            verbs: vec![
                                "get".into(),
                                "list".into(),
                                "watch".into(),
                                "create".into(),
                                "delete".into(),
                            ],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["".into()],
                            resources: vec!["configmaps".into()],
                            verbs: vec![
                                "get".into(),
                                "list".into(),
                                "watch".into(),
                                "create".into(),
                                "patch".into(),
                                "delete".into(),
                            ],
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                uid: "myapp-deploy-uid".into(),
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
            },
        );
        // Root input created by a platform kubebuilder operator with `"manager"` owning `spec.replicas`.
        cluster.objects.insert(StoredObject::new(
            myapp_key,
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "platform-app",
                    "namespace": "apps",
                    "uid": "myapp-1",
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}}]
                },
                "spec": {"replicas": 2}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "platform-app-dep",
                    "namespace": "apps",
                    "uid": "dep-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "platform-app", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}}]
                },
                "spec": {"replicas": 2}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            other_owner_key,
            json!({
                "apiVersion": "other.io/v1",
                "kind": "OtherApp",
                "metadata": {"name": "other-app", "namespace": "team-b", "uid": "other-uid-1"}
            }),
        ));
        // Another kubebuilder operator's ConfigMap in team-b written as `"manager"`.
        cluster.objects.insert(StoredObject::new(
            foreign_cm_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "other-cm",
                    "namespace": "team-b",
                    "uid": "cm-foreign-1",
                    "ownerReferences": [{"apiVersion": "other.io/v1", "kind": "OtherApp", "name": "other-app", "uid": "other-uid-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {"f:k": {}}}}]
                },
                "data": {"k": "v"}
            }),
        ));

        let mut sb = SpecDrivenKubebuilderBackend(InMemorySandboxBackend::default());
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("assay"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st = cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Converged);
        assert_eq!(st.observed_field_managers, vec!["manager".to_string()]);
        assert!(cluster.objects.get(&dep_key).is_some());
        assert!(cluster.objects.get(&foreign_cm_key).is_some());
        assert_eq!(sb.0.total_provisioned, 1);
    }

    #[test]
    fn kubelet_heartbeat_during_settling_shadow_is_not_learned_as_target_manager() {
        struct SettlingShadowBackend(InMemorySandboxBackend);
        impl SandboxBackend for SettlingShadowBackend {
            fn ensure_sandbox(
                &mut self,
                req: SandboxRequest,
            ) -> Result<
                cupeler_sandbox::backend::ActiveSandboxInfo,
                cupeler_sandbox::backend::SandboxError,
            > {
                let myapp_key = ObjectKey::namespaced(
                    GvrSelector::new("example.io", "v1", "myapps"),
                    "apps",
                    "web",
                );
                let dep_key = ObjectKey::namespaced(
                    GvrSelector::new("apps", "v1", "deployments"),
                    "apps",
                    "web-dep",
                );
                let mut shadow = ClusterSnapshot {
                    objects: req.seed.objects.clone(),
                };
                if let Some(myapp) = req.seed.objects.get(&myapp_key) {
                    let uid = myapp.uid().unwrap_or("myapp-1");
                    shadow.insert(StoredObject::new(
                        dep_key,
                        json!({
                            "apiVersion": "apps/v1",
                            "kind": "Deployment",
                            "metadata": {
                                "name": "web-dep",
                                "namespace": "apps",
                                "uid": "shadow-dep-1",
                                "ownerReferences": [{
                                    "apiVersion": "example.io/v1",
                                    "kind": "MyApp",
                                    "name": "web",
                                    "uid": uid,
                                    "controller": true
                                }],
                                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                            },
                            "spec": {"replicas": 1}
                        }),
                    ));
                }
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
                self.0.entries.insert(
                    req.assay_id,
                    cupeler_sandbox::backend::InMemorySandboxEntry {
                        info: info.clone(),
                        boot_seed: Arc::clone(&req.seed),
                        target_status: ShadowPollStatus::Quiescent(shadow),
                        settling: true,
                    },
                );
                Ok(info)
            }

            fn poll_sandbox(
                &self,
                assay_id: &str,
            ) -> Result<ShadowPollStatus, cupeler_sandbox::backend::SandboxError> {
                self.0.poll_sandbox(assay_id)
            }

            fn teardown_sandbox(
                &mut self,
                assay_id: &str,
            ) -> Result<(), cupeler_sandbox::backend::SandboxError> {
                self.0.teardown_sandbox(assay_id)
            }

            fn active_sandboxes(
                &self,
                cupel_ns: &str,
                cupel_name: &str,
            ) -> Vec<cupeler_sandbox::backend::ActiveSandboxInfo> {
                self.0.active_sandboxes(cupel_ns, cupel_name)
            }

            fn boot_seed(&self, assay_id: &str) -> Option<Arc<SanitizedSeed>> {
                self.0.boot_seed(assay_id)
            }
        }

        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
        let node_gvr = GvrSelector::core("v1", "nodes");

        let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");
        let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");
        let node_key = ObjectKey::cluster(node_gvr, "worker-1");

        let mut cluster = InMemoryCluster::default();
        let mut cpl = sample_cupel(AssayMode::Audit);
        cpl.metadata.namespace = Some("apps".into());
        cpl.spec.target_ref.name = "myapp-controller-manager".into();
        cpl.spec.status_strip.clear();
        cluster.upsert_cupel(cpl);
        cluster.workloads.insert(
            ("apps".into(), "myapp-controller-manager".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo {
                    deployment_name: "myapp-controller-manager".into(),
                    namespace: "apps".into(),
                    service_account: "myapp-controller-manager".into(),
                    container_name: "manager".into(),
                    served_versions: BTreeMap::from([(
                        ("example.io".into(), "myapps".into()),
                        "v1".into(),
                    )]),
                    rbac_rules: vec![
                        RbacRule {
                            api_groups: vec!["example.io".into()],
                            resources: vec!["myapps".into()],
                            verbs: vec!["get".into(), "list".into(), "watch".into()],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["apps".into()],
                            resources: vec!["deployments".into()],
                            verbs: vec![
                                "get".into(),
                                "list".into(),
                                "watch".into(),
                                "create".into(),
                                "delete".into(),
                            ],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["".into()],
                            resources: vec!["nodes".into()],
                            verbs: vec![
                                "get".into(),
                                "list".into(),
                                "watch".into(),
                                "patch".into(),
                            ],
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                uid: "myapp-deploy-uid".into(),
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
            },
        );
        cluster.objects.insert(StoredObject::new(
            myapp_key,
            json!({"apiVersion": "example.io/v1", "kind": "MyApp", "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1"}}),
        ));
        cluster.objects.insert(StoredObject::new(
            dep_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps",
                    "uid": "dep-1",
                    "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"replicas": 1}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            node_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {
                    "name": "worker-1",
                    "uid": "node-1",
                    "labels": {"kubernetes.io/hostname": "worker-1"},
                    "managedFields": [
                        {
                            "manager": "kubelet",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "time": "2026-12-15T00:00:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:kubernetes.io/hostname": {}}}}
                        },
                        {
                            "manager": "kubelet",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "subresource": "status",
                            "time": "2026-12-15T00:00:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:status": {"f:conditions": {}}}
                        }
                    ]
                },
                "status": {"conditions": [{"type": "Ready", "status": "True", "lastHeartbeatTime": "2026-12-15T00:00:00Z"}]}
            }),
        ));

        let mut sb = SettlingShadowBackend(InMemorySandboxBackend::default());
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("boot"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );

        // Simulate a kubelet heartbeat in live prod while shadow is settling (digest remains equal).
        cluster.objects.insert(StoredObject::new(
            node_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {
                    "name": "worker-1",
                    "uid": "node-1",
                    "labels": {"kubernetes.io/hostname": "worker-1"},
                    "managedFields": [
                        {
                            "manager": "kubelet",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "time": "2026-12-15T00:05:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:kubernetes.io/hostname": {}}}}
                        },
                        {
                            "manager": "kubelet",
                            "operation": "Update",
                            "apiVersion": "v1",
                            "subresource": "status",
                            "time": "2026-12-15T00:05:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:status": {"f:conditions": {}}}
                        }
                    ]
                },
                "status": {"conditions": [{"type": "Ready", "status": "True", "lastHeartbeatTime": "2026-12-15T00:05:00Z"}]}
            }),
        ));

        sb.0.advance_all();
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("finish"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st = cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Converged);
        assert_eq!(st.observed_field_managers, vec!["manager".to_string()]);
        assert!(!st.observed_field_managers.contains(&"kubelet".to_string()));
        assert!(cluster.objects.get(&node_key).is_some());
    }

    #[test]
    fn periodic_scheduled_assays_reuse_observed_managers_in_single_sandbox_and_reset_on_new_target_generation()
     {
        struct RolloutAwareLabelerShadow {
            inner: InMemorySandboxBackend,
            manager_name: String,
        }
        impl SandboxBackend for RolloutAwareLabelerShadow {
            fn ensure_sandbox(
                &mut self,
                req: SandboxRequest,
            ) -> Result<
                cupeler_sandbox::backend::ActiveSandboxInfo,
                cupeler_sandbox::backend::SandboxError,
            > {
                let myapp_key = ObjectKey::namespaced(
                    GvrSelector::new("example.io", "v1", "myapps"),
                    "apps",
                    "web",
                );
                let mut shadow = ClusterSnapshot {
                    objects: req.seed.objects.clone(),
                };
                if let Some(mut myapp) = shadow.get(&myapp_key).cloned() {
                    if let Some(meta) = myapp
                        .raw
                        .get_mut("metadata")
                        .and_then(|m| m.as_object_mut())
                    {
                        meta.entry("labels")
                            .or_insert_with(|| json!({}))
                            .as_object_mut()
                            .expect("labels")
                            .insert("example.io/reconciled".into(), json!("true"));
                        let mfs = meta
                            .entry("managedFields")
                            .or_insert_with(|| json!([]))
                            .as_array_mut()
                            .expect("managedFields");
                        mfs.retain(|e| {
                            e.get("manager").and_then(|v| v.as_str())
                                != Some(self.manager_name.as_str())
                        });
                        mfs.push(json!({
                            "manager": self.manager_name,
                            "operation": "Apply",
                            "apiVersion": "example.io/v1",
                            "time": "2026-12-15T00:01:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:metadata": {"f:labels": {"f:example.io/reconciled": {}}}}
                        }));
                    }
                    shadow.insert(myapp);
                }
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
                self.inner.total_provisioned = self.inner.total_provisioned.saturating_add(1);
                self.inner.entries.insert(
                    req.assay_id,
                    cupeler_sandbox::backend::InMemorySandboxEntry {
                        info: info.clone(),
                        boot_seed: Arc::clone(&req.seed),
                        target_status: ShadowPollStatus::Quiescent(shadow),
                        settling: false,
                    },
                );
                Ok(info)
            }

            fn poll_sandbox(
                &self,
                assay_id: &str,
            ) -> Result<ShadowPollStatus, cupeler_sandbox::backend::SandboxError> {
                self.inner.poll_sandbox(assay_id)
            }

            fn teardown_sandbox(
                &mut self,
                assay_id: &str,
            ) -> Result<(), cupeler_sandbox::backend::SandboxError> {
                self.inner.teardown_sandbox(assay_id)
            }

            fn active_sandboxes(
                &self,
                cupel_ns: &str,
                cupel_name: &str,
            ) -> Vec<cupeler_sandbox::backend::ActiveSandboxInfo> {
                self.inner.active_sandboxes(cupel_ns, cupel_name)
            }

            fn boot_seed(&self, assay_id: &str) -> Option<Arc<SanitizedSeed>> {
                self.inner.boot_seed(assay_id)
            }
        }

        let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
        let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");

        let mut cluster = InMemoryCluster {
            now_secs: 100,
            ..Default::default()
        };
        let mut cpl = sample_cupel(AssayMode::Audit);
        cpl.metadata.namespace = Some("apps".into());
        cpl.spec.target_ref.name = "custom-op-deploy".into();
        cpl.spec.status_strip.clear();
        cluster.upsert_cupel(cpl);
        cluster.workloads.insert(
            ("apps".into(), "custom-op-deploy".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo {
                    deployment_name: "custom-op-deploy".into(),
                    namespace: "apps".into(),
                    service_account: "custom-op-sa".into(),
                    container_name: "op".into(),
                    served_versions: BTreeMap::from([(
                        ("example.io".into(), "myapps".into()),
                        "v1".into(),
                    )]),
                    rbac_rules: vec![RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into(), "patch".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                uid: "deploy-uid-1".into(),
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
            },
        );
        cluster.objects.insert(StoredObject::new(
            myapp_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "web",
                    "namespace": "apps",
                    "uid": "myapp-1",
                    "labels": {"example.io/reconciled": "true"},
                    "managedFields": [{
                        "manager": "myapp-reconciler-v1",
                        "operation": "Apply",
                        "apiVersion": "example.io/v1",
                        "time": "2026-12-15T00:00:00Z",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:metadata": {"f:labels": {"f:example.io/reconciled": {}}}}
                    }]
                }
            }),
        ));

        let mut sb = RolloutAwareLabelerShadow {
            inner: InMemorySandboxBackend::default(),
            manager_name: "myapp-reconciler-v1".into(),
        };
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");

        // Initial assay: Pass 1 learns "myapp-reconciler-v1" and triggers 1-pass refinement;
        // Pass 2 converges cleanly (2 sandboxes total).
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("pass1"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("pass2"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let mut st = cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("c")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Converged);
        assert_eq!(st.assay_run_counter, 2);
        assert_eq!(sb.inner.total_provisioned, 2);
        assert_eq!(
            st.observed_field_managers,
            vec!["myapp-reconciler-v1".to_string()]
        );
        assert_eq!(
            st.observed_managers_target_uid.as_deref(),
            Some("deploy-uid-1")
        );
        assert_eq!(st.observed_managers_target_generation, Some(1));

        // Three consecutive scheduled assays with unchanged target UID & generation each boot
        // exactly 1 sandbox and increment `assay_run_counter` by 1.
        for cycle in 1..=3u64 {
            cluster.now_secs = st.next_assay_at_secs.expect("deadline");
            assert_eq!(
                reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("scheduled"),
                ReconcileOutcome::RequeueAfterSecs(300)
            );
            st = cluster
                .get_cupel("apps", "cpl")
                .expect("get")
                .expect("c")
                .status
                .expect("st");
            assert_eq!(st.phase, CupelPhase::Converged);
            assert_eq!(st.assay_run_counter, 2 + cycle);
            assert_eq!(
                sb.inner.total_provisioned,
                usize::try_from(2 + cycle).expect("u")
            );
            assert_eq!(
                st.observed_field_managers,
                vec!["myapp-reconciler-v1".to_string()]
            );
        }

        // Rolling out a new target image (generation = 2, new field manager "myapp-reconciler-v2")
        // invalidates cached v1 managers and re-learns cleanly.
        cluster
            .workloads
            .get_mut(&("apps".into(), "custom-op-deploy".into()))
            .expect("w")
            .generation = 2;
        sb.manager_name = "myapp-reconciler-v2".into();
        cluster.objects.insert(StoredObject::new(
            myapp_key,
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {
                    "name": "web",
                    "namespace": "apps",
                    "uid": "myapp-1",
                    "labels": {"example.io/reconciled": "true"},
                    "managedFields": [{
                        "manager": "myapp-reconciler-v2",
                        "operation": "Apply",
                        "apiVersion": "example.io/v1",
                        "time": "2026-12-15T00:00:00Z",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:metadata": {"f:labels": {"f:example.io/reconciled": {}}}}
                    }]
                }
            }),
        ));
        cluster.now_secs = st.next_assay_at_secs.expect("deadline");
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("v2-pass1"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("v2-pass2"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let st_v2 = cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("c")
            .status
            .expect("st");
        assert_eq!(st_v2.phase, CupelPhase::Converged);
        assert_eq!(
            st_v2.observed_field_managers,
            vec!["myapp-reconciler-v2".to_string()]
        );
        assert_eq!(
            st_v2.observed_managers_target_uid.as_deref(),
            Some("deploy-uid-1")
        );
        assert_eq!(st_v2.observed_managers_target_generation, Some(2));
    }

    #[test]
    fn separate_creator_and_patcher_managers_detect_comanaged_drift_without_global_ownership() {
        struct DualManagerShadowBackend(InMemorySandboxBackend);
        impl SandboxBackend for DualManagerShadowBackend {
            fn ensure_sandbox(
                &mut self,
                req: SandboxRequest,
            ) -> Result<
                cupeler_sandbox::backend::ActiveSandboxInfo,
                cupeler_sandbox::backend::SandboxError,
            > {
                let svc_gvr = GvrSelector::core("v1", "services");
                let child_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "child-svc");
                let shared_svc_key = ObjectKey::namespaced(svc_gvr, "apps", "shared-svc");

                let mut shadow = ClusterSnapshot {
                    objects: req.seed.objects.clone(),
                };
                // Recreate selector-matched child Service identically as `svc-creator`.
                shadow.insert(StoredObject::new(
                    child_svc_key,
                    json!({
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {
                            "name": "child-svc",
                            "namespace": "apps",
                            "uid": "shadow-child-1",
                            "labels": {"managed-by": "dual-op"},
                            "managedFields": [{
                                "manager": "svc-creator",
                                "operation": "Apply",
                                "apiVersion": "v1",
                                "fieldsType": "FieldsV1",
                                "fieldsV1": {"f:spec": {"f:type": {}}}
                            }]
                        },
                        "spec": {"type": "ClusterIP"}
                    }),
                ));
                // Patch `metadata.labels.synced = "true"` onto `shared-svc` via SSA as `label-patcher`.
                if let Some(mut shared) = shadow.get(&shared_svc_key).cloned() {
                    if let Some(meta) = shared
                        .raw
                        .get_mut("metadata")
                        .and_then(|m| m.as_object_mut())
                    {
                        meta.entry("labels")
                            .or_insert_with(|| json!({}))
                            .as_object_mut()
                            .expect("labels")
                            .insert("synced".into(), json!("true"));
                        meta.entry("managedFields")
                            .or_insert_with(|| json!([]))
                            .as_array_mut()
                            .expect("managedFields")
                            .push(json!({
                                "manager": "label-patcher",
                                "operation": "Apply",
                                "apiVersion": "v1",
                                "fieldsType": "FieldsV1",
                                "fieldsV1": {"f:metadata": {"f:labels": {"f:synced": {}}}}
                            }));
                    }
                    shadow.insert(shared);
                }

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
                self.0.total_provisioned = self.0.total_provisioned.saturating_add(1);
                self.0.entries.insert(
                    req.assay_id,
                    cupeler_sandbox::backend::InMemorySandboxEntry {
                        info: info.clone(),
                        boot_seed: Arc::clone(&req.seed),
                        target_status: ShadowPollStatus::Quiescent(shadow),
                        settling: self.0.start_settling,
                    },
                );
                Ok(info)
            }

            fn poll_sandbox(
                &self,
                assay_id: &str,
            ) -> Result<ShadowPollStatus, cupeler_sandbox::backend::SandboxError> {
                self.0.poll_sandbox(assay_id)
            }

            fn teardown_sandbox(
                &mut self,
                assay_id: &str,
            ) -> Result<(), cupeler_sandbox::backend::SandboxError> {
                self.0.teardown_sandbox(assay_id)
            }

            fn active_sandboxes(
                &self,
                cupel_ns: &str,
                cupel_name: &str,
            ) -> Vec<cupeler_sandbox::backend::ActiveSandboxInfo> {
                self.0.active_sandboxes(cupel_ns, cupel_name)
            }

            fn boot_seed(&self, assay_id: &str) -> Option<Arc<SanitizedSeed>> {
                self.0.boot_seed(assay_id)
            }
        }

        let svc_gvr = GvrSelector::core("v1", "services");
        let child_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "child-svc");
        let shared_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "shared-svc");
        let foreign_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "foreign-svc");

        let mut cluster = InMemoryCluster::default();
        let mut cpl = sample_cupel(AssayMode::Audit);
        cpl.metadata.namespace = Some("apps".into());
        cpl.spec.target_ref.name = "dual-op-controller".into();
        cpl.spec.status_strip.clear();
        cpl.spec.discovery.extra_child_selectors = vec![ChildSelector {
            gvr: svc_gvr,
            namespace: Some("apps".into()),
            match_labels: BTreeMap::from([("managed-by".into(), "dual-op".into())]),
        }];
        cluster.upsert_cupel(cpl);
        cluster.workloads.insert(
            ("apps".into(), "dual-op-controller".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo {
                    deployment_name: "dual-op-controller".into(),
                    namespace: "apps".into(),
                    service_account: "dual-op-sa".into(),
                    container_name: "manager".into(),
                    rbac_rules: vec![RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["services".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "patch".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                uid: "dual-op-uid".into(),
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
            },
        );
        cluster.objects.insert(StoredObject::new(
            child_svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "child-svc",
                    "namespace": "apps",
                    "uid": "prod-child-1",
                    "labels": {"managed-by": "dual-op"},
                    "managedFields": [{
                        "manager": "svc-creator",
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:spec": {"f:type": {}}}
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            shared_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "shared-svc",
                    "namespace": "apps",
                    "uid": "prod-shared-1",
                    "labels": {"app": "shared"}
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        // Unrelated Service carrying `label-patcher` in prod that the shadow never touches:
        // keeping patcher evidence object-local avoids stripping or flagging this Service.
        cluster.objects.insert(StoredObject::new(
            foreign_svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "foreign-svc",
                    "namespace": "apps",
                    "uid": "prod-foreign-1",
                    "labels": {"foreign": "keep"},
                    "managedFields": [{
                        "manager": "label-patcher",
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:metadata": {"f:labels": {"f:foreign": {}}}}
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));

        let mut sb = DualManagerShadowBackend(InMemorySandboxBackend {
            start_settling: true,
            ..Default::default()
        });
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("boot"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );
        sb.0.advance_all();
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("finish"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );

        let st = cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Diverged);
        // Creation evidence stays scoped to `svc-creator` (not granting `label-patcher` cluster-wide ownership).
        assert_eq!(st.observed_field_managers, vec!["svc-creator".to_string()]);
        let summary = st.last_assay.expect("summary");
        assert_eq!(summary.divergences.len(), 1);
        assert_eq!(summary.divergences[0].key, shared_svc_key);
        assert_eq!(
            summary.divergences[0].kind,
            cupeler_types::DivergenceKind::SpecMismatch
        );
        assert_ne!(summary.divergences[0].key, foreign_svc_key);
    }
}
