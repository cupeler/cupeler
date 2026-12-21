//! Target workload lock release, fencing, scrubbing, circuit-breaking, and
//! finalizer cleanup helpers for [`super::reconcile_cupel`].

use cupeler_core::quiescence::QuiescenceVerdict;
use cupeler_core::remediate::{RemediationStep, plan_oscillation_remediation};
use cupeler_sandbox::backend::SandboxBackend;
use cupeler_types::{
    ActiveTargetLock, AssayMode, AssaySummary, AssayVerdict, CupelPhase, DriftClass,
    RemediationActionKind, RemediationReceiptOutcome, ResourceDivergence, TargetRef,
};

use super::shadow_assay::teardown_all_sandboxes;
use super::status::{
    ReconcileCtx, build_assay_id, commit_and_teardown, finish_periodic,
    preserved_managers_across_restart,
};
use super::{FINALIZER_NAME, MAX_FENCE_DRAIN_WAIT_SECS, ReconcileOutcome};
use crate::port::{
    CIRCUIT_BROKEN_ANNOTATION, CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION,
    ClusterPort, FENCE_PLAN_ANNOTATION, FENCED_BY_ANNOTATION, PersistedFencePlan,
    PersistedScrubAction, PortError, TargetExpectedRevision, TargetWorkloadStatus,
};

pub(super) fn is_supported_target_ref(target_ref: &TargetRef) -> bool {
    target_ref.is_supported_deployment()
}

pub(super) fn same_target_ref(a: &TargetRef, b: &TargetRef, default_ns: &str) -> bool {
    a.api_version == b.api_version
        && a.kind == b.kind
        && a.name == b.name
        && a.namespace.as_deref().unwrap_or(default_ns)
            == b.namespace.as_deref().unwrap_or(default_ns)
}

pub(super) fn lock_matches_spec(lock: &ActiveTargetLock, ctx: &ReconcileCtx<'_>) -> bool {
    lock.target_namespace == ctx.target_ns
        && lock.pause_annotation == ctx.pause_annotation
        && same_target_ref(&lock.target_ref, &ctx.cupel.spec.target_ref, ctx.target_ns)
}

pub(super) fn release_target_effects(
    cluster: &mut impl ClusterPort,
    owner_tag: &str,
    target_ns: &str,
    target_ref: &TargetRef,
    pause_annotation: &str,
    restart_token: &str,
) -> Result<(), PortError> {
    if !is_supported_target_ref(target_ref) {
        return Ok(());
    }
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
                    .map(String::as_str)
                    == Some(owner_tag)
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

/// Releases any self-owned fence or circuit-breaker latch on the previously
/// locked target and (when in-namespace and valid) the currently configured target.
pub(super) fn release_lock_and_spec_target(
    ctx: &ReconcileCtx<'_>,
    restart_token: &str,
    cluster: &mut impl ClusterPort,
) -> Result<(), PortError> {
    if let Some(lock) = ctx.prev_target_lock {
        release_target_effects(
            cluster,
            &ctx.owner_tag,
            &lock.target_namespace,
            &lock.target_ref,
            &lock.pause_annotation,
            restart_token,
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
            restart_token,
        )?;
    }
    Ok(())
}

pub(super) fn finalize_cupel(
    ctx: &ReconcileCtx<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
    let token = format!("delete-{}", ctx.generation);
    release_lock_and_spec_target(ctx, &token, cluster)?;

    let mut remaining = ctx.cupel.metadata.finalizers.clone().unwrap_or_default();
    remaining.retain(|f| f != FINALIZER_NAME);
    cluster.patch_cupel_finalizers(ctx.ns, ctx.name, ctx.rv, remaining)?;
    Ok(ReconcileOutcome::AwaitChange)
}

pub(super) struct TargetControlConflict<'a> {
    pub(super) run_seq: Option<u64>,
    pub(super) summary: AssaySummary,
    pub(super) rv: Option<&'a str>,
    pub(super) has_wildcard_rbac: bool,
    pub(super) has_unversioned_crd: bool,
    pub(super) remediation_attempts_override: Option<(Option<i64>, u32)>,
    pub(super) detail: String,
}

pub(super) fn wait_sibling_target_control(
    ctx: &ReconcileCtx<'_>,
    conflict: TargetControlConflict<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let mut builder = ctx
        .status(CupelPhase::WaitingProdQuiescent)
        .last_assay(Some(conflict.summary))
        .target_lock(None)
        .pending_bounce(None)
        .snapshot_invalidations(0)
        .observed_field_managers(Vec::new())
        .last_remediation_at(None)
        .wildcard_rbac(conflict.has_wildcard_rbac)
        .unversioned_crd(conflict.has_unversioned_crd)
        .ready(
            "False",
            "WaitingSiblingTargetControl",
            format!(
                "target workload control held concurrently or workload changed ({}); waiting before reassessing",
                conflict.detail
            ),
        );
    if let Some(run_seq) = conflict.run_seq {
        builder = builder.run_seq(run_seq);
    }
    if let Some((rem_gen, rem_attempts)) = conflict.remediation_attempts_override {
        builder = builder
            .remediation_generation(rem_gen)
            .remediation_attempts(rem_attempts);
    }
    commit_and_teardown(
        ctx,
        conflict.rv,
        builder.build(),
        ReconcileOutcome::RequeueAfterSecs(ctx.cupel.spec.prod_quiet_period_seconds.max(1)),
        cluster,
        sandboxes,
    )
}

/// Carries previously learned `observed_field_managers` onto `target_st`
/// before a `cupeler`-initiated target mutation (returning `None` when
/// `targetRef` changed). When `allow_prior_step_bump` is `true`, permits a
/// single `+1` generation hop from an immediately preceding `cupeler` step
/// (such as `FencingTarget`, `AbortingScrub`, or `CircuitBreakingTarget`);
/// otherwise requires an exact `(uid, generation)` match so external image
/// upgrades invalidate stale managers.
fn carry_managers_before_mutation(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
    allow_prior_step_bump: bool,
) -> Option<(Vec<String>, String, i64)> {
    if ctx.target_changed || ctx.prev_observed_managers.is_empty() {
        return None;
    }
    if allow_prior_step_bump {
        preserved_managers_across_restart(
            &ctx.prev_observed_managers,
            ctx.prev_observed_managers_target_uid.as_deref(),
            ctx.prev_observed_managers_target_gen,
            target_st,
        )
    } else if ctx.prev_observed_managers_target_uid.as_deref() == Some(target_st.uid.as_str())
        && ctx.prev_observed_managers_target_gen == Some(target_st.generation)
    {
        Some((
            ctx.prev_observed_managers.clone(),
            target_st.uid.clone(),
            target_st.generation,
        ))
    } else {
        None
    }
}

/// Advances `carried` field managers across a just-completed `cupeler`-initiated
/// target mutation (`unfence_and_restart_target`, `circuit_break_target`,
/// `clear_circuit_breaker`, or `bounce_target_pods`) by re-reading the target
/// workload status.
fn advance_managers_after_target_mutation(
    carried: Option<(Vec<String>, String, i64)>,
    ctx: &ReconcileCtx<'_>,
    cluster: &impl ClusterPort,
) -> Option<(Vec<String>, String, i64)> {
    carried.and_then(|(mgrs, uid, gen_n)| {
        cluster
            .target_workload_status(ctx.target_ns, &ctx.cupel.spec.target_ref)
            .ok()
            .and_then(|post_st| {
                preserved_managers_across_restart(&mgrs, Some(uid.as_str()), Some(gen_n), &post_st)
            })
    })
}

pub(super) fn handle_circuit_breaker(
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

    let owned_by_self = broken_by == Some(ctx.owner_tag.as_str());
    let can_rearm = owned_by_self
        && (ctx.cupel.spec.mode == AssayMode::Audit
            || broken_gen.is_some_and(|g| ctx.generation > g));
    let prior_break_step_pending =
        owned_by_self && ctx.prev_ready_reason() == Some("CircuitBreakingTarget");
    let carried_managers = carry_managers_before_mutation(ctx, target_st, prior_break_step_pending);

    if can_rearm {
        cluster.clear_circuit_breaker(
            ctx.target_ns,
            &ctx.cupel.spec.target_ref,
            ctx.pause_annotation,
            &ctx.owner_tag,
            &format!("rearm-g{}", ctx.generation),
        )?;
        let post_rearm_managers =
            advance_managers_after_target_mutation(carried_managers, ctx, cluster);
        let status = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .last_remediation_at(Some(ctx.now))
            .remediation_generation(None)
            .remediation_attempts(0)
            .last_remediation_assay_id(None)
            .last_remediation_outcome(None)
            .target_lock(None)
            .pending_bounce(None)
            .snapshot_invalidations(0)
            .observed_field_managers_preserved(post_rearm_managers)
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
    let ready_msg = if target_st.spec_replicas == 0 {
        "target scaled to 0 after write war"
    } else {
        "target paused with circuit-breaker latch after write war"
    };
    let mut builder = ctx
        .status(CupelPhase::CircuitBroken)
        .observed_generation(Some(ctx.generation))
        .last_assay(Some(summary))
        .target_lock(owned_by_self.then(|| ctx.current_target_lock()))
        .pending_bounce(None)
        .snapshot_invalidations(0)
        .observed_field_managers_preserved(carried_managers)
        .last_remediation_at(None)
        .ready("False", "CircuitBroken", ready_msg);
    if let Some(pending) = ctx.prev_pending_bounce {
        let (rem_gen, rem_attempts) =
            resolve_unapplied_pending_bounce_budget(ctx, pending, target_st);
        builder = builder
            .remediation_generation(rem_gen)
            .remediation_attempts(rem_attempts);
    }
    let status = builder.build();
    let outcome = if owned_by_self {
        ReconcileOutcome::AwaitChange
    } else {
        ReconcileOutcome::RequeueAfterSecs(ctx.cupel.spec.prod_quiet_period_seconds.max(1))
    };
    commit_and_teardown(ctx, ctx.rv, status, outcome, cluster, sandboxes).map(Some)
}

/// Computes `(remediation_generation, remediation_attempts)` when dropping an
/// unconfirmed `pending` bounce intent against `target_st`:
/// - Different `Cupel` generation (`pending.generation != ctx.generation`): reset
///   to `(None, 0)` for the new generation.
/// - Provably unapplied on this target (`target_st.uid != pending.target_uid` or
///   `target_st.generation == pending.target_generation`): refund the pre-charged
///   attempt back to `pending.attempt_number - 1`.
/// - Ambiguous same-UID generation advance (`target_st.uid == pending.target_uid`
///   and `target_st.generation != pending.target_generation`): keep the attempt
///   reserved so a sibling restart overwriting `RESTARTED_GEN_ANNOTATION` never
///   causes `maxRemediationAttempts` to be exceeded.
pub(super) fn resolve_unapplied_pending_bounce_budget(
    ctx: &ReconcileCtx<'_>,
    pending: &cupeler_types::PendingBounceStatus,
    target_st: &TargetWorkloadStatus,
) -> (Option<i64>, u32) {
    if pending.generation != ctx.generation {
        return (None, 0);
    }
    if target_st.uid != pending.target_uid || target_st.generation == pending.target_generation {
        let refunded = pending.attempt_number.saturating_sub(1);
        ((refunded > 0).then_some(ctx.generation), refunded)
    } else {
        (
            Some(ctx.generation),
            ctx.prev_rem_attempts.max(pending.attempt_number),
        )
    }
}

/// Persists a durable remediation-attempt receipt (`lastRemediationAssayId`,
/// `lastRemediationOutcome`, `remediationAttempts`, `remediationGeneration`,
/// `lastRemediationAtSecs`) on `CupelStatus` *before* calling
/// `unfence_and_restart_target`, ensuring a crash or status write conflict right
/// after unfencing cannot lose attempt accounting or resume an aborted scrub.
#[allow(clippy::too_many_arguments)]
fn persist_remediation_receipt(
    ctx: &ReconcileCtx<'_>,
    receipt_assay_id: &str,
    outcome: RemediationReceiptOutcome,
    next_attempts: u32,
    updated_assay: Option<AssaySummary>,
    preserved_managers: Option<(Vec<String>, String, i64)>,
    cluster: &mut impl ClusterPort,
) -> Result<(u32, u64, Option<String>), PortError> {
    let already_accounted = ctx.prev_last_rem_assay_id.as_deref() == Some(receipt_assay_id)
        && ctx.prev_rem_gen == Some(ctx.generation)
        && ctx.prev_last_rem_at.is_some()
        && (ctx.prev_last_rem_outcome == Some(outcome)
            || ctx.prev_last_rem_outcome == Some(RemediationReceiptOutcome::Aborted));
    if already_accounted {
        return Ok((
            ctx.prev_rem_attempts,
            ctx.prev_last_rem_at.unwrap_or(ctx.now),
            ctx.cupel.metadata.resource_version.clone(),
        ));
    }

    let (reason, message) = match outcome {
        RemediationReceiptOutcome::Completed => (
            "RecordingRemediationAttempt",
            "persisting remediation attempt receipt before unfencing target workload",
        ),
        RemediationReceiptOutcome::Aborted => (
            "AbortingScrub",
            "persisting aborted scrub decision before unfencing target workload",
        ),
    };
    let mut builder = ctx
        .status(CupelPhase::Remediating)
        .target_lock(Some(ctx.current_target_lock()))
        .observed_field_managers_preserved(preserved_managers)
        .last_remediation_at(Some(ctx.now))
        .remediation_generation(Some(ctx.generation))
        .remediation_attempts(next_attempts)
        .last_remediation_assay_id(Some(receipt_assay_id.to_string()))
        .last_remediation_outcome(Some(outcome))
        .ready("False", reason, message);
    if let Some(summary) = updated_assay {
        builder = builder.last_assay(Some(summary));
    }
    let updated = cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, builder.build())?;
    Ok((next_attempts, ctx.now, updated.metadata.resource_version))
}

#[allow(clippy::too_many_arguments)]
fn abort_fence_scrub(
    ctx: &ReconcileCtx<'_>,
    carried_managers: Option<(Vec<String>, String, i64)>,
    receipt_assay_id: &str,
    restart_token: &str,
    summary_detail: String,
    ready_msg: String,
    next_attempts: u32,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let updated_assay = ctx.last_assay().map(|mut summary| {
        summary.message = Some(summary_detail);
        summary
    });
    let (accounted_attempts, accounted_rem_at, next_rv) = persist_remediation_receipt(
        ctx,
        receipt_assay_id,
        RemediationReceiptOutcome::Aborted,
        next_attempts,
        updated_assay.clone(),
        carried_managers.clone(),
        cluster,
    )?;
    cluster.unfence_and_restart_target(
        ctx.target_ns,
        &ctx.cupel.spec.target_ref,
        ctx.pause_annotation,
        Some(&ctx.owner_tag),
        restart_token,
    )?;
    let post_abort_managers =
        advance_managers_after_target_mutation(carried_managers, ctx, cluster);
    finish_periodic(
        ctx,
        next_rv.as_deref(),
        ctx.status(CupelPhase::Diverged)
            .observed_generation(Some(ctx.generation))
            .last_assay(updated_assay)
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers_preserved(post_abort_managers)
            .last_remediation_at(Some(accounted_rem_at))
            .remediation_generation(Some(ctx.generation))
            .remediation_attempts(accounted_attempts)
            .last_remediation_assay_id(Some(receipt_assay_id.to_string()))
            .last_remediation_outcome(Some(RemediationReceiptOutcome::Aborted))
            .ready("False", "ScrubAbandoned", ready_msg),
        cluster,
        sandboxes,
    )
}

/// Finalizes an aborted scrub whose target unfence already succeeded before a
/// status conflict or controller restart interrupted the terminal `ScrubAbandoned` write.
pub(super) fn finish_interrupted_abort(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Option<ReconcileOutcome>, PortError> {
    if ctx.cupel.spec.mode != AssayMode::Remediate
        || ctx.prev_status.map(|s| s.phase) != Some(CupelPhase::Remediating)
        || ctx.prev_last_rem_outcome != Some(RemediationReceiptOutcome::Aborted)
        || ctx.prev_rem_gen != Some(ctx.generation)
        || ctx.prev_pending_bounce.is_some()
        || ctx.prev_ready_reason() != Some("AbortingScrub")
    {
        return Ok(None);
    }
    let detail = ctx
        .last_assay()
        .and_then(|a| a.message)
        .unwrap_or_else(|| "scrub plan aborted and target unfenced".into());
    let preserved_managers = carry_managers_before_mutation(ctx, target_st, true);
    finish_periodic(
        ctx,
        ctx.rv,
        ctx.status(CupelPhase::Diverged)
            .observed_generation(Some(ctx.generation))
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers_preserved(preserved_managers)
            .last_remediation_at(ctx.prev_last_rem_at)
            .ready(
                "False",
                "ScrubAbandoned",
                format!("{detail}; unfenced target and scheduled fresh assessment"),
            ),
        cluster,
        sandboxes,
    )
    .map(Some)
}

/// Finalizes a completed remediation scrub whose target unfence already landed
/// before a status conflict or controller restart interrupted the terminal
/// `WaitingPostRemediationSettle` write.
pub(super) fn finish_interrupted_completed_unfence(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Option<ReconcileOutcome>, PortError> {
    if ctx.cupel.spec.mode != AssayMode::Remediate
        || ctx.prev_status.map(|s| s.phase) != Some(CupelPhase::Remediating)
        || ctx.prev_last_rem_outcome != Some(RemediationReceiptOutcome::Completed)
        || ctx.prev_rem_gen != Some(ctx.generation)
        || ctx.prev_pending_bounce.is_some()
        || ctx.prev_ready_reason() != Some("RecordingRemediationAttempt")
    {
        return Ok(None);
    }
    let preserved_managers = carry_managers_before_mutation(ctx, target_st, true);
    let next_status = ctx
        .status(CupelPhase::Remediating)
        .target_lock(None)
        .snapshot_invalidations(0)
        .observed_field_managers_preserved(preserved_managers)
        .last_remediation_at(Some(ctx.prev_last_rem_at.unwrap_or(ctx.now)))
        .remediation_generation(Some(ctx.generation))
        .remediation_attempts(ctx.prev_rem_attempts)
        .last_remediation_assay_id(ctx.prev_last_rem_assay_id.clone())
        .last_remediation_outcome(Some(RemediationReceiptOutcome::Completed))
        .ready(
            "False",
            "WaitingPostRemediationSettle",
            "recovered post-unfence remediation completion; waiting for rollout and post-remediation quiet window",
        )
        .build();
    commit_and_teardown(
        ctx,
        ctx.rv,
        next_status,
        ReconcileOutcome::RequeueAfterSecs(ctx.cupel.spec.prod_quiet_period_seconds.max(1)),
        cluster,
        sandboxes,
    )
    .map(Some)
}

pub(super) struct BounceCompletion<'a> {
    pub(super) run_seq: Option<u64>,
    pub(super) rv: Option<&'a str>,
    pub(super) pending_generation: i64,
    pub(super) assay_id: String,
    pub(super) attempt_number: u32,
    pub(super) summary: Option<AssaySummary>,
    pub(super) preserved_managers: Option<(Vec<String>, String, i64)>,
    pub(super) has_wildcard_rbac: bool,
    pub(super) has_unversioned_crd: bool,
    pub(super) message: &'a str,
}

/// Shared bounce completion path used after an immediate bounce, a retried
/// pending bounce, or confirming an already-applied bounce token after a crash
/// or status write conflict. Explicitly handles obsolete `Cupel` generations so
/// a confirmed old bounce never consumes a new generation's attempt budget.
pub(super) fn commit_bounce_completion(
    ctx: &ReconcileCtx<'_>,
    completion: BounceCompletion<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let same_gen = completion.pending_generation == ctx.generation;
    let phase = if same_gen && ctx.cupel.spec.mode == AssayMode::Remediate {
        CupelPhase::Remediating
    } else {
        CupelPhase::WaitingProdQuiescent
    };
    let mut builder = ctx
        .status(phase)
        .target_lock(None)
        .pending_bounce(None)
        .snapshot_invalidations(0)
        .observed_field_managers_preserved(completion.preserved_managers)
        .last_remediation_at(Some(ctx.now))
        .remediation_generation(same_gen.then_some(ctx.generation))
        .remediation_attempts(if same_gen {
            completion.attempt_number
        } else {
            0
        })
        .last_remediation_assay_id(same_gen.then(|| completion.assay_id.clone()))
        .last_remediation_outcome(same_gen.then_some(RemediationReceiptOutcome::Completed))
        .wildcard_rbac(completion.has_wildcard_rbac)
        .unversioned_crd(completion.has_unversioned_crd)
        .ready("False", "WaitingPostRemediationSettle", completion.message);
    if let Some(seq) = completion.run_seq {
        builder = builder.run_seq(seq);
    }
    if let Some(summary) = completion.summary {
        builder = builder.last_assay(Some(summary));
    }
    commit_and_teardown(
        ctx,
        completion.rv,
        builder.build(),
        ReconcileOutcome::RequeueAfterSecs(ctx.cupel.spec.prod_quiet_period_seconds.max(1)),
        cluster,
        sandboxes,
    )
}

/// Confirms a write-ahead `BounceTargetPods` intent whose token already landed
/// on the expected target workload UID (`target_st.uid == pending.target_uid`),
/// committing the attempt receipt *before* a sibling fence or circuit breaker
/// can drop `pendingBounce` without counting the bounce.
pub(super) fn confirm_applied_pending_bounce(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Option<ReconcileOutcome>, PortError> {
    let Some(pending) = ctx.prev_pending_bounce else {
        return Ok(None);
    };
    if target_st.uid != pending.target_uid
        || target_st.restarted_generation.as_deref() != Some(pending.assay_id.as_str())
    {
        return Ok(None);
    }
    let preserved = preserved_managers_across_restart(
        &ctx.prev_observed_managers,
        ctx.prev_observed_managers_target_uid.as_deref(),
        ctx.prev_observed_managers_target_gen,
        target_st,
    );
    commit_bounce_completion(
        ctx,
        BounceCompletion {
            run_seq: None,
            rv: ctx.rv,
            pending_generation: pending.generation,
            assay_id: pending.assay_id.clone(),
            attempt_number: pending.attempt_number,
            summary: None,
            preserved_managers: preserved,
            has_wildcard_rbac: ctx.prev_has_wildcard_rbac,
            has_unversioned_crd: ctx.prev_has_unversioned_crd,
            message: "confirmed target pod bounce; waiting for rollout and post-remediation quiet window",
        },
        cluster,
        sandboxes,
    )
    .map(Some)
}

/// Reconciles an unapplied write-ahead `BounceTargetPods` intent after
/// confirming no sibling fence or circuit breaker holds the target workload,
/// cancelling obsolete intents or issuing the bounce against the expected
/// workload revision.
pub(super) fn reconcile_pending_bounce(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Option<ReconcileOutcome>, PortError> {
    let Some(pending) = ctx.prev_pending_bounce else {
        return Ok(None);
    };

    // Bounce token has NOT landed on the expected Deployment UID yet.
    if ctx.cupel.spec.mode != AssayMode::Remediate || pending.generation != ctx.generation {
        let (rem_gen, rem_attempts) =
            resolve_unapplied_pending_bounce_budget(ctx, pending, target_st);
        let status = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .target_lock(None)
            .pending_bounce(None)
            .snapshot_invalidations(0)
            .remediation_generation(rem_gen)
            .remediation_attempts(rem_attempts)
            .ready(
                "False",
                "BounceCancelled",
                "cancelled obsolete pending pod bounce after Cupel mode or generation change",
            )
            .build();
        return commit_and_teardown(
            ctx,
            ctx.rv,
            status,
            ReconcileOutcome::RequeueImmediate,
            cluster,
            sandboxes,
        )
        .map(Some);
    }

    let summary = ctx.last_assay().unwrap_or_else(|| {
        AssaySummary::new(
            pending.assay_id.clone(),
            ctx.generation,
            AssayVerdict::Diverged,
            Some(DriftClass::InMemoryOrMissedEventDrift),
            Some(RemediationActionKind::BounceController),
            Vec::new(),
            Some("reconciling pending target pod bounce".into()),
        )
    });

    if target_st.uid != pending.target_uid
        || target_st.generation != pending.target_generation
        || !target_st.is_rollout_progressed()
    {
        let rem_override = Some(resolve_unapplied_pending_bounce_budget(
            ctx, pending, target_st,
        ));
        let detail = if target_st.uid != pending.target_uid {
            "target workload UID changed before pending bounce applied".to_string()
        } else if target_st.generation != pending.target_generation {
            "target workload generation advanced with a different restart token before pending bounce confirmation; keeping attempt reserved".to_string()
        } else {
            "target workload rollout still progressing before pending bounce applied".to_string()
        };
        return wait_sibling_target_control(
            ctx,
            TargetControlConflict {
                run_seq: None,
                summary,
                rv: ctx.rv,
                has_wildcard_rbac: ctx.prev_has_wildcard_rbac,
                has_unversioned_crd: ctx.prev_has_unversioned_crd,
                remediation_attempts_override: rem_override,
                detail,
            },
            cluster,
            sandboxes,
        )
        .map(Some);
    }

    let expected_rev = TargetExpectedRevision::new(&pending.target_uid, pending.target_generation);
    match cluster.bounce_target_pods(
        ctx.target_ns,
        &ctx.cupel.spec.target_ref,
        &expected_rev,
        &pending.assay_id,
    ) {
        Ok(()) => {
            let carried = carry_managers_before_mutation(ctx, target_st, false);
            let preserved = advance_managers_after_target_mutation(carried, ctx, cluster);
            commit_bounce_completion(
                ctx,
                BounceCompletion {
                    run_seq: None,
                    rv: ctx.rv,
                    pending_generation: ctx.generation,
                    assay_id: pending.assay_id.clone(),
                    attempt_number: pending.attempt_number,
                    summary: None,
                    preserved_managers: preserved,
                    has_wildcard_rbac: ctx.prev_has_wildcard_rbac,
                    has_unversioned_crd: ctx.prev_has_unversioned_crd,
                    message: "bounced target pods; waiting for rollout and post-remediation quiet window",
                },
                cluster,
                sandboxes,
            )
            .map(Some)
        }
        Err(PortError::Conflict(msg)) => {
            let refunded = pending.attempt_number.saturating_sub(1);
            wait_sibling_target_control(
                ctx,
                TargetControlConflict {
                    run_seq: None,
                    summary,
                    rv: ctx.rv,
                    has_wildcard_rbac: ctx.prev_has_wildcard_rbac,
                    has_unversioned_crd: ctx.prev_has_unversioned_crd,
                    remediation_attempts_override: Some((
                        (refunded > 0).then_some(ctx.generation),
                        refunded,
                    )),
                    detail: msg,
                },
                cluster,
                sandboxes,
            )
            .map(Some)
        }
        Err(err) => Err(err),
    }
}

pub(super) fn drive_active_fence(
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

    let mut carried_fence_managers = match parsed_plan.as_ref().and_then(|plan| {
        let expected_uid = plan.target_uid.as_deref()?;
        let expected_gen = plan.target_generation?;
        Some((plan, expected_uid, expected_gen))
    }) {
        Some((plan, expected_uid, expected_gen)) => {
            if ctx.target_changed
                || ctx.prev_observed_managers.is_empty()
                || target_st.uid != expected_uid
            {
                None
            } else {
                // Only a non-empty plan calls `mark_target_scrub_completed` and
                // bumps `metadata.generation` from `expected_gen` to
                // `expected_gen + 1`. An empty plan is created with
                // `scrub_completed == true` and never calls it, so any
                // generation above `expected_gen` indicates an external edit.
                let completed_nonempty_scrub = plan.scrub_completed && !plan.actions.is_empty();
                let target_gen_matches = if completed_nonempty_scrub {
                    target_st.generation == expected_gen
                        || target_st.generation == expected_gen.saturating_add(1)
                } else {
                    target_st.generation == expected_gen
                };
                let prev_uid = ctx.prev_observed_managers_target_uid.as_deref();
                let prev_gen_matches = prev_uid == Some(expected_uid)
                    && ctx.prev_observed_managers_target_gen.is_some_and(|g| {
                        g >= expected_gen.saturating_sub(1) && g <= target_st.generation
                    });
                if target_gen_matches && prev_gen_matches {
                    Some((
                        ctx.prev_observed_managers.clone(),
                        target_st.uid.clone(),
                        target_st.generation,
                    ))
                } else {
                    None
                }
            }
        }
        None => carry_managers_before_mutation(ctx, target_st, true),
    };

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
        let post_cancel_managers =
            advance_managers_after_target_mutation(carried_fence_managers, ctx, cluster);
        let (rem_gen, rem_attempts) = if ctx.prev_rem_gen == Some(ctx.generation) {
            (Some(ctx.generation), ctx.prev_rem_attempts)
        } else {
            (None, 0)
        };
        let status = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .target_lock(None)
            .snapshot_invalidations(0)
            .observed_field_managers_preserved(post_cancel_managers)
            .last_remediation_at(Some(ctx.now))
            .remediation_generation(rem_gen)
            .remediation_attempts(rem_attempts)
            .ready(
                "False",
                "FenceCancelled",
                "cancelled obsolete fence after Cupel generation or mode change; waiting for target settle",
            )
            .build();
        return commit_and_teardown(
            ctx,
            ctx.rv,
            status,
            ReconcileOutcome::RequeueAfterSecs(ctx.cupel.spec.prod_quiet_period_seconds.max(1)),
            cluster,
            sandboxes,
        )
        .map(Some);
    }

    let attempts_for_gen = if ctx.prev_rem_gen == Some(ctx.generation) {
        ctx.prev_rem_attempts
    } else {
        0
    };
    let next_attempts = attempts_for_gen.saturating_add(1);
    let receipt_assay_id = parsed_plan
        .as_ref()
        .and_then(|p| p.assay_id.clone())
        .filter(|id| !id.trim().is_empty())
        .or_else(|| ctx.last_assay().map(|a| a.assay_id))
        .unwrap_or_else(|| {
            build_assay_id(
                ctx.cupel,
                ctx.ns,
                ctx.name,
                ctx.generation,
                ctx.prev_counter,
            )
        });

    // If a prior reconcile already persisted an Aborted decision for this exact
    // assay ID (for example after a drain timeout or terminal scrub error) and
    // crashed/failed while unfencing, proceed straight to unfence & cleanup
    // without re-entering drain wait or executing abandoned scrub actions.
    let already_aborted = ctx.prev_last_rem_assay_id.as_deref() == Some(receipt_assay_id.as_str())
        && ctx.prev_rem_gen == Some(ctx.generation)
        && ctx.prev_last_rem_outcome == Some(RemediationReceiptOutcome::Aborted);
    if already_aborted {
        let detail = ctx
            .last_assay()
            .and_then(|a| a.message)
            .unwrap_or_else(|| "scrub plan previously aborted before unfencing".into());
        return abort_fence_scrub(
            ctx,
            carried_fence_managers.clone(),
            &receipt_assay_id,
            &format!("abort-g{}-r{}", ctx.generation, ctx.prev_counter),
            detail.clone(),
            format!("scrub aborted ({detail}); unfenced target and scheduled fresh assessment"),
            next_attempts,
            cluster,
            sandboxes,
        )
        .map(Some);
    }

    let Some((plan, expected_target_uid, expected_target_gen)) = parsed_plan.and_then(|p| {
        if !p.is_complete_for_resume() {
            return None;
        }
        let uid = p.target_uid.clone()?;
        let generation = p.target_generation?;
        Some((p, uid, generation))
    }) else {
        return abort_fence_scrub(
            ctx,
            carried_fence_managers.clone(),
            &receipt_assay_id,
            &format!("corrupt-plan-g{}-r{}", ctx.generation, ctx.prev_counter),
            "aborted scrub plan because cupeler.org/fence-plan annotation was missing, malformed, or incomplete"
                .into(),
            "fence-plan annotation missing, malformed, or missing required fields (assayId/generation/fencedAtSecs/targetUid/targetGeneration); unfenced target without scrubbing and scheduled fresh assessment".into(),
            next_attempts,
            cluster,
            sandboxes,
        )
        .map(Some);
    };

    if !plan.scrub_completed
        && (target_st.uid != expected_target_uid || target_st.generation != expected_target_gen)
    {
        return abort_fence_scrub(
            ctx,
            carried_fence_managers.clone(),
            &receipt_assay_id,
            &format!("target-mutated-g{}-r{}", ctx.generation, ctx.prev_counter),
            format!(
                "aborted scrub plan because target workload identity or generation changed during fence (expected uid={expected_target_uid} gen={expected_target_gen}, actual uid={} gen={})",
                target_st.uid, target_st.generation
            ),
            "target workload mutated or replaced while fenced before scrub completed; unfenced target without scrubbing and scheduled fresh assessment".into(),
            next_attempts,
            cluster,
            sandboxes,
        )
        .map(Some);
    }

    if !target_st.are_pods_terminated() {
        let drain_timed_out = plan
            .fenced_at_secs
            .is_some_and(|t0| ctx.now.saturating_sub(t0) >= MAX_FENCE_DRAIN_WAIT_SECS);
        if drain_timed_out {
            return abort_fence_scrub(
                ctx,
                carried_fence_managers.clone(),
                &receipt_assay_id,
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
            .observed_field_managers_preserved(carried_fence_managers)
            .ready(
                "False",
                "WaitingTargetFenceDrain",
                "waiting for fenced target Deployment pods to terminate",
            )
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        return Ok(Some(ReconcileOutcome::RequeueAfterSecs(2)));
    }

    if !plan.scrub_completed {
        let scrub_guard = crate::port::ScrubTargetGuard {
            expected: TargetExpectedRevision::new(expected_target_uid, expected_target_gen),
            fenced_by: ctx.owner_tag.clone(),
            assay_id: Some(receipt_assay_id.clone()),
        };
        for action in plan.actions {
            let step_result = match action {
                PersistedScrubAction::DeleteObject { key, preconditions } => cluster.delete_object(
                    ctx.target_ns,
                    &ctx.cupel.spec.target_ref,
                    &scrub_guard,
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
                    &scrub_guard,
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
                        carried_fence_managers.clone(),
                        &receipt_assay_id,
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
        carried_fence_managers =
            advance_managers_after_target_mutation(carried_fence_managers, ctx, cluster);
    }

    let (accounted_attempts, accounted_rem_at, next_rv) = persist_remediation_receipt(
        ctx,
        &receipt_assay_id,
        RemediationReceiptOutcome::Completed,
        next_attempts,
        None,
        carried_fence_managers.clone(),
        cluster,
    )?;

    cluster.unfence_and_restart_target(
        ctx.target_ns,
        &ctx.cupel.spec.target_ref,
        ctx.pause_annotation,
        Some(&ctx.owner_tag),
        &format!("resume-g{}-r{}", ctx.generation, ctx.prev_counter),
    )?;
    let post_unfence_managers =
        advance_managers_after_target_mutation(carried_fence_managers, ctx, cluster);
    let next_status = ctx
        .status(CupelPhase::Remediating)
        .target_lock(None)
        .snapshot_invalidations(0)
        .observed_field_managers_preserved(post_unfence_managers)
        .last_remediation_at(Some(accounted_rem_at))
        .remediation_generation(Some(ctx.generation))
        .remediation_attempts(accounted_attempts)
        .last_remediation_assay_id(Some(receipt_assay_id))
        .last_remediation_outcome(Some(RemediationReceiptOutcome::Completed))
        .ready(
            "False",
            "WaitingPostRemediationSettle",
            "unfenced target workload; waiting for rollout and post-remediation quiet window",
        )
        .build();
    commit_and_teardown(
        ctx,
        next_rv.as_deref(),
        next_status,
        ReconcileOutcome::RequeueAfterSecs(ctx.cupel.spec.prod_quiet_period_seconds.max(1)),
        cluster,
        sandboxes,
    )
    .map(Some)
}

pub(super) fn handle_oscillation(
    ctx: &ReconcileCtx<'_>,
    target_st: &TargetWorkloadStatus,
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
            finish_periodic(
                ctx,
                ctx.rv,
                ctx.status(CupelPhase::Oscillating)
                    .observed_generation(Some(ctx.generation))
                    .snapshot_invalidations(0)
                    .last_assay(Some(summary))
                    .last_remediation_at(None)
                    .wildcard_rbac(has_wildcard_rbac)
                    .unversioned_crd(has_unversioned_crd)
                    .ready("False", "SingleControllerHotLoop", &msg),
                cluster,
                sandboxes,
            )
        }
        QuiescenceVerdict::TwoControllerWriteWar {
            key, rv_changes, ..
        } => {
            let plan = plan_oscillation_remediation(&ctx.cupel.spec);
            let breaker_step = plan.executable_steps.iter().find_map(|step| match step {
                RemediationStep::CircuitBreak {
                    pause_annotation,
                    allow_scale_zero,
                } => Some((pause_annotation.as_str(), *allow_scale_zero)),
                _ => None,
            });

            if let Some((pause_annotation, allow_scale_zero)) = breaker_step {
                let summary = AssaySummary::new(
                    assay_id,
                    ctx.generation,
                    AssayVerdict::Oscillating,
                    plan.drift_class,
                    Some(plan.recommended_action),
                    Vec::new(),
                    Some("target circuit-broken due to multi-controller write war".into()),
                );
                let carried_managers = carry_managers_before_mutation(ctx, target_st, false);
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
                        .observed_field_managers_preserved(carried_managers.clone())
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

                let expected_rev = TargetExpectedRevision::from_status(target_st);
                match cluster.circuit_break_target(
                    ctx.target_ns,
                    &ctx.cupel.spec.target_ref,
                    &expected_rev,
                    pause_annotation,
                    &ctx.owner_tag,
                    ctx.generation,
                    allow_scale_zero,
                ) {
                    Ok(()) => {}
                    Err(PortError::Conflict(msg)) => {
                        return wait_sibling_target_control(
                            ctx,
                            TargetControlConflict {
                                run_seq: None,
                                summary,
                                rv: next_rv.as_deref(),
                                has_wildcard_rbac,
                                has_unversioned_crd,
                                remediation_attempts_override: None,
                                detail: msg,
                            },
                            cluster,
                            sandboxes,
                        );
                    }
                    Err(err) => return Err(err),
                }
                let post_break_managers =
                    advance_managers_after_target_mutation(carried_managers, ctx, cluster);
                let ready_msg = if allow_scale_zero {
                    "target scaled to 0 after write war"
                } else {
                    "target paused with circuit-breaker latch after write war (allowScaleToZeroCircuitBreak=false)"
                };
                let status = ctx
                    .status(CupelPhase::CircuitBroken)
                    .observed_generation(Some(ctx.generation))
                    .last_assay(Some(summary))
                    .target_lock(Some(target_lock))
                    .snapshot_invalidations(0)
                    .observed_field_managers_preserved(post_break_managers)
                    .last_remediation_at(None)
                    .wildcard_rbac(has_wildcard_rbac)
                    .unversioned_crd(has_unversioned_crd)
                    .ready("False", "CircuitBroken", ready_msg)
                    .build();
                commit_and_teardown(
                    ctx,
                    next_rv.as_deref(),
                    status,
                    ReconcileOutcome::AwaitChange,
                    cluster,
                    sandboxes,
                )
            } else {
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
                finish_periodic(
                    ctx,
                    ctx.rv,
                    ctx.status(CupelPhase::Oscillating)
                        .observed_generation(Some(ctx.generation))
                        .snapshot_invalidations(0)
                        .last_assay(Some(summary))
                        .last_remediation_at(None)
                        .wildcard_rbac(has_wildcard_rbac)
                        .unversioned_crd(has_unversioned_crd)
                        .ready(
                            "False",
                            "Oscillating",
                            "production multi-controller write war detected",
                        ),
                    cluster,
                    sandboxes,
                )
            }
        }
        QuiescenceVerdict::InsufficientSamples
        | QuiescenceVerdict::Settling { .. }
        | QuiescenceVerdict::Quiescent { .. } => unreachable!(),
    }
}
