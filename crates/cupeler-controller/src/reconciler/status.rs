//! Context, status builder, deterministic assay ID generation, and schedule
//! timing helpers for [`super::reconcile_cupel`].

use cupeler_core::discovery::is_generic_field_manager;
use cupeler_core::hash::DeterministicHasher;
use cupeler_sandbox::backend::SandboxBackend;
use cupeler_types::{
    ActiveAssayStatus, ActiveTargetLock, AssaySummary, Cupel, CupelCondition, CupelPhase,
    CupelSpec, CupelStatus, PendingBounceStatus, RemediationReceiptOutcome,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;

use super::shadow_assay::teardown_all_sandboxes;
use super::{MAX_SNAPSHOT_INVALIDATIONS, ReconcileOutcome};
use crate::port::{ClusterPort, PortError, TargetWorkloadStatus};

pub(super) struct ReconcileCtx<'a> {
    pub(super) cupel: &'a Cupel,
    pub(super) ns: &'a str,
    pub(super) name: &'a str,
    pub(super) owner_tag: String,
    pub(super) target_ns: &'a str,
    pub(super) rv: Option<&'a str>,
    pub(super) generation: i64,
    pub(super) pause_annotation: &'a str,
    pub(super) now: u64,
    pub(super) prev_status: Option<&'a CupelStatus>,
    pub(super) prev_counter: u64,
    pub(super) floor_run_seq: u64,
    pub(super) prev_rem_gen: Option<i64>,
    pub(super) prev_rem_attempts: u32,
    pub(super) prev_last_rem_at: Option<u64>,
    pub(super) prev_rollout_wait_started_at: Option<u64>,
    pub(super) prev_last_rem_assay_id: Option<String>,
    pub(super) prev_last_rem_outcome: Option<RemediationReceiptOutcome>,
    pub(super) prev_pending_bounce: Option<&'a PendingBounceStatus>,
    pub(super) prev_active_assay: Option<&'a ActiveAssayStatus>,
    pub(super) prev_target_lock: Option<&'a ActiveTargetLock>,
    pub(super) lock_verified_absent: bool,
    pub(super) prev_snapshot_invalidations: u32,
    pub(super) prev_observed_managers: Vec<String>,
    pub(super) prev_observed_managers_target_uid: Option<String>,
    pub(super) prev_observed_managers_target_gen: Option<i64>,
    pub(super) active_target_id: Option<(String, i64)>,
    pub(super) target_changed: bool,
    pub(super) prev_has_wildcard_rbac: bool,
    pub(super) prev_has_unversioned_crd: bool,
}

impl<'a> ReconcileCtx<'a> {
    pub(super) fn from_cupel(
        cupel: &'a Cupel,
        ns: &'a str,
        name: &'a str,
        now: u64,
        max_active_run_seq: u64,
    ) -> Self {
        let generation = cupel.metadata.generation.unwrap_or(1);
        let prev_status = cupel.status.as_ref();
        let prev_counter = prev_status.map_or(0, |s| s.assay_run_counter);
        let floor_run_seq = prev_counter.max(max_active_run_seq);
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
            prev_counter,
            floor_run_seq,
            prev_rem_gen: prev_status.and_then(|s| s.remediation_generation),
            prev_rem_attempts: prev_status.map_or(0, |s| s.remediation_attempts),
            prev_last_rem_at: prev_status.and_then(|s| s.last_remediation_at_secs),
            prev_rollout_wait_started_at: prev_status.and_then(|s| s.rollout_wait_started_at_secs),
            prev_last_rem_assay_id: prev_status.and_then(|s| s.last_remediation_assay_id.clone()),
            prev_last_rem_outcome: prev_status.and_then(|s| s.last_remediation_outcome),
            prev_pending_bounce: prev_status.and_then(|s| s.pending_bounce.as_ref()),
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

    pub(super) fn reusable_observed_managers(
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

    pub(super) fn prev_conditions(&self) -> &[CupelCondition] {
        self.prev_status.map_or(&[], |s| s.conditions.as_slice())
    }

    pub(super) fn prev_ready_reason(&self) -> Option<&str> {
        self.prev_conditions()
            .iter()
            .find(|c| c.type_ == "Ready")
            .map(|c| c.reason.as_str())
    }

    pub(super) fn last_assay(&self) -> Option<AssaySummary> {
        self.prev_status.and_then(|s| s.last_assay.clone())
    }

    pub(super) fn current_target_lock(&self) -> ActiveTargetLock {
        let mut target_ref = self.cupel.spec.target_ref.clone();
        target_ref.namespace = Some(self.target_ns.to_string());
        ActiveTargetLock {
            target_namespace: self.target_ns.to_string(),
            target_ref,
            pause_annotation: self.pause_annotation.to_string(),
        }
    }

    /// Builds a clean reset status (clearing `last_assay`, `target_lock`,
    /// `pending_bounce`, `snapshot_invalidations`, observed field managers,
    /// remediation receipts/counters, and discovery flags) with
    /// `observed_generation` set to `Some(self.generation)`.
    pub(super) fn reset_status(&'a self, phase: CupelPhase) -> StatusBuilder<'a> {
        self.status(phase)
            .observed_generation(Some(self.generation))
            .last_assay(None)
            .target_lock(None)
            .pending_bounce(None)
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .last_remediation_at(None)
            .rollout_wait_started_at(None)
            .remediation_generation(None)
            .remediation_attempts(0)
            .last_remediation_assay_id(None)
            .last_remediation_outcome(None)
            .wildcard_rbac(false)
            .unversioned_crd(false)
    }

    pub(super) fn status(&'a self, phase: CupelPhase) -> StatusBuilder<'a> {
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
            assay_run_counter: self.floor_run_seq,
            active_assay: None,
            active_target_lock: default_lock,
            pending_bounce: None,
            snapshot_invalidation_count: self.prev_snapshot_invalidations,
            observed_field_managers,
            observed_managers_target_uid,
            observed_managers_target_generation,
            last_assay: self.last_assay(),
            next_assay_at_secs: None,
            last_remediation_at_secs: self.prev_last_rem_at,
            rollout_wait_started_at_secs: None,
            remediation_generation: self.prev_rem_gen,
            remediation_attempts: self.prev_rem_attempts,
            last_remediation_assay_id: self.prev_last_rem_assay_id.clone(),
            last_remediation_outcome: self.prev_last_rem_outcome,
            ready_status: "False",
            ready_reason: "",
            ready_message: String::new(),
            has_wildcard_rbac: self.prev_has_wildcard_rbac,
            has_unversioned_crd: self.prev_has_unversioned_crd,
            snapshot_changed: None,
        }
    }
}

/// Persists `status` using `rv`, tears down all active sandboxes for the
/// `Cupel`, and returns `outcome`, enforcing the reconciler's write-before-
/// teardown invariant (`floor_run_seq` persisted before deletion) in one place.
pub(super) fn commit_and_teardown(
    ctx: &ReconcileCtx<'_>,
    rv: Option<&str>,
    status: CupelStatus,
    outcome: ReconcileOutcome,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    cluster.update_cupel_status(ctx.ns, ctx.name, rv, status)?;
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    Ok(outcome)
}

/// Sets `next_assay_at_secs` from `spec.scheduleIntervalSeconds`, persists
/// status before tearing down active sandboxes, and returns the matching
/// periodic [`ReconcileOutcome`].
pub(super) fn finish_periodic(
    ctx: &ReconcileCtx<'_>,
    rv: Option<&str>,
    builder: StatusBuilder<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let deadline = next_schedule_deadline(ctx.now, ctx.cupel.spec.schedule_interval_seconds);
    let status = builder.next_assay_at(deadline).build();
    let outcome = periodic(ctx.now, deadline, ctx.cupel.spec.schedule_interval_seconds);
    commit_and_teardown(ctx, rv, status, outcome, cluster, sandboxes)
}

/// Builds a collision-free assay identifier bounded well under Kubernetes' 63-char
/// namespace/label limits using [`DeterministicHasher`] over `(uid, ns, name)`,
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
    let mut hasher = DeterministicHasher::new();
    hasher.write_str(uid);
    hasher.write_str(ns);
    hasher.write_str(name);
    let full_hex = hasher.finish_hex64();
    let suffix = format!("-g{generation}-r{run_seq}");
    let max_hex = 49usize.saturating_sub(suffix.len()).clamp(8, 16);
    format!("{}{suffix}", &full_hex[..max_hex])
}

/// Preserves `managers` across a `cupeler`-initiated target workload mutation
/// (fence, unfence/restart, or pod bounce) when `post_st` still has the exact
/// same workload `uid` and advanced by at most one generation.
pub(super) fn preserved_managers_across_restart(
    managers: &[String],
    prev_uid: Option<&str>,
    prev_gen: Option<i64>,
    post_st: &TargetWorkloadStatus,
) -> Option<(Vec<String>, String, i64)> {
    if managers.is_empty() {
        return None;
    }
    let same_uid = prev_uid == Some(post_st.uid.as_str());
    let valid_gen = prev_gen
        .is_some_and(|pg| post_st.generation >= pg && post_st.generation <= pg.saturating_add(1));
    if same_uid && valid_gen {
        Some((managers.to_vec(), post_st.uid.clone(), post_st.generation))
    } else {
        None
    }
}

pub(super) fn next_schedule_deadline(now: u64, interval_secs: u64) -> Option<u64> {
    (interval_secs > 0).then(|| now.saturating_add(interval_secs))
}

pub(super) fn periodic(now: u64, deadline: Option<u64>, interval_secs: u64) -> ReconcileOutcome {
    if interval_secs == 0 {
        return ReconcileOutcome::AwaitChange;
    }
    let wait_secs = deadline
        .map_or(interval_secs, |d| d.saturating_sub(now))
        .max(1);
    ReconcileOutcome::RequeueAfterSecs(wait_secs)
}

pub(super) fn shadow_poll_interval_secs(spec: &CupelSpec) -> u64 {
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

pub(super) struct StatusBuilder<'a> {
    ctx: &'a ReconcileCtx<'a>,
    phase: CupelPhase,
    observed_generation: Option<i64>,
    assay_run_counter: u64,
    active_assay: Option<ActiveAssayStatus>,
    active_target_lock: Option<ActiveTargetLock>,
    pending_bounce: Option<PendingBounceStatus>,
    snapshot_invalidation_count: u32,
    observed_field_managers: Vec<String>,
    observed_managers_target_uid: Option<String>,
    observed_managers_target_generation: Option<i64>,
    last_assay: Option<AssaySummary>,
    next_assay_at_secs: Option<u64>,
    last_remediation_at_secs: Option<u64>,
    rollout_wait_started_at_secs: Option<u64>,
    remediation_generation: Option<i64>,
    remediation_attempts: u32,
    last_remediation_assay_id: Option<String>,
    last_remediation_outcome: Option<RemediationReceiptOutcome>,
    ready_status: &'a str,
    ready_reason: &'a str,
    ready_message: String,
    has_wildcard_rbac: bool,
    has_unversioned_crd: bool,
    snapshot_changed: Option<(u32, String)>,
}

impl<'a> StatusBuilder<'a> {
    pub(super) fn observed_generation(mut self, observed_generation: Option<i64>) -> Self {
        self.observed_generation = observed_generation;
        self
    }

    pub(super) fn run_seq(mut self, run_seq: u64) -> Self {
        self.assay_run_counter = run_seq.max(self.ctx.floor_run_seq);
        self
    }

    pub(super) fn active_assay(mut self, active_assay: Option<ActiveAssayStatus>) -> Self {
        self.active_assay = active_assay;
        self
    }

    pub(super) fn target_lock(mut self, lock: Option<ActiveTargetLock>) -> Self {
        self.active_target_lock = lock;
        self
    }

    pub(super) fn pending_bounce(mut self, pending: Option<PendingBounceStatus>) -> Self {
        self.pending_bounce = pending;
        self
    }

    pub(super) fn snapshot_invalidations(mut self, count: u32) -> Self {
        self.snapshot_invalidation_count = count;
        self
    }

    pub(super) fn observed_field_managers(mut self, managers: Vec<String>) -> Self {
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

    pub(super) fn observed_field_managers_for(
        mut self,
        managers: Vec<String>,
        target_uid: String,
        target_generation: i64,
    ) -> Self {
        if managers.is_empty() {
            self.observed_field_managers = Vec::new();
            self.observed_managers_target_uid = None;
            self.observed_managers_target_generation = None;
        } else {
            self.observed_field_managers = managers;
            self.observed_managers_target_uid = Some(target_uid);
            self.observed_managers_target_generation = Some(target_generation);
        }
        self
    }

    pub(super) fn observed_field_managers_preserved(
        self,
        preserved: Option<(Vec<String>, String, i64)>,
    ) -> Self {
        match preserved {
            Some((managers, uid, gen_n)) => self.observed_field_managers_for(managers, uid, gen_n),
            None => self.observed_field_managers(Vec::new()),
        }
    }

    pub(super) fn last_assay(mut self, last_assay: Option<AssaySummary>) -> Self {
        self.last_assay = last_assay;
        self
    }

    pub(super) fn next_assay_at(mut self, deadline: Option<u64>) -> Self {
        self.next_assay_at_secs = deadline;
        self
    }

    pub(super) fn last_remediation_at(mut self, ts: Option<u64>) -> Self {
        self.last_remediation_at_secs = ts;
        self
    }

    pub(super) fn rollout_wait_started_at(mut self, ts: Option<u64>) -> Self {
        self.rollout_wait_started_at_secs = ts;
        self
    }

    pub(super) fn remediation_generation(mut self, gen_n: Option<i64>) -> Self {
        self.remediation_generation = gen_n;
        self
    }

    pub(super) fn remediation_attempts(mut self, attempts: u32) -> Self {
        self.remediation_attempts = attempts;
        self
    }

    pub(super) fn last_remediation_assay_id(mut self, assay_id: Option<String>) -> Self {
        self.last_remediation_assay_id = assay_id;
        self
    }

    pub(super) fn last_remediation_outcome(
        mut self,
        outcome: Option<RemediationReceiptOutcome>,
    ) -> Self {
        self.last_remediation_outcome = outcome;
        self
    }

    pub(super) fn wildcard_rbac(mut self, has_wildcard_rbac: bool) -> Self {
        self.has_wildcard_rbac = has_wildcard_rbac;
        self
    }

    pub(super) fn unversioned_crd(mut self, has_unversioned_crd: bool) -> Self {
        self.has_unversioned_crd = has_unversioned_crd;
        self
    }

    pub(super) fn snapshot_changed(mut self, changed: Option<(u32, String)>) -> Self {
        self.snapshot_changed = changed;
        self
    }

    pub(super) fn ready(
        mut self,
        status: &'a str,
        reason: &'a str,
        message: impl Into<String>,
    ) -> Self {
        self.ready_status = status;
        self.ready_reason = reason;
        self.ready_message = message.into();
        self
    }

    pub(super) fn build(self) -> CupelStatus {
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
        let unopted_shared_managers: Vec<&str> = self
            .observed_field_managers
            .iter()
            .filter(|m| {
                is_generic_field_manager(m)
                    && !self
                        .ctx
                        .cupel
                        .spec
                        .discovery
                        .field_managers
                        .iter()
                        .any(|explicit| explicit == *m)
            })
            .map(String::as_str)
            .collect();
        if !unopted_shared_managers.is_empty() {
            let names = unopted_shared_managers.join(", ");
            conditions.push(make_condition(
                "CoverageReduced",
                "True",
                "SharedFieldManagerName",
                &format!(
                    "observed shared field manager name(s) [{names}] cannot be attributed cluster-wide; stale co-managed fields on unowned objects are only checked when the shadow writes the same path (configure spec.discovery.fieldManagers to opt in, which also claims ManagerOnly children written by that name)"
                ),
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
            pending_bounce: self.pending_bounce,
            snapshot_invalidation_count: self.snapshot_invalidation_count,
            observed_field_managers: self.observed_field_managers,
            observed_managers_target_uid: self.observed_managers_target_uid,
            observed_managers_target_generation: self.observed_managers_target_generation,
            discovery_has_wildcard_rbac: self.has_wildcard_rbac,
            discovery_has_unversioned_crd: self.has_unversioned_crd,
            last_assay: self.last_assay,
            next_assay_at_secs: self.next_assay_at_secs,
            last_remediation_at_secs: self.last_remediation_at_secs,
            rollout_wait_started_at_secs: self.rollout_wait_started_at_secs,
            remediation_generation: self.remediation_generation,
            remediation_attempts: self.remediation_attempts,
            last_remediation_assay_id: self.last_remediation_assay_id,
            last_remediation_outcome: self.last_remediation_outcome,
            conditions,
        }
    }
}
