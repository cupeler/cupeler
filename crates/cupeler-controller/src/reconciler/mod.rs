//! Reconciliation state machine for `Cupel` (`cupeler.org/v1alpha1`)
//! resources.
//!
//! Every transition derives exclusively from durable cluster state
//! (`Cupel` metadata/status, active `cupeler-assay-*` sandboxes, and durable
//! `cupeler.org/fenced-by` / `cupeler.org/circuit-broken` annotations on the
//! target workload), so mid-flight controller restarts recover deterministically.

mod shadow_assay;
mod status;
mod target_control;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::sync::Arc;

use cupeler_core::discovery::{
    ControllerTargetInfo, DiscoveredFootprint, discover_footprint, is_generic_controller_manager,
    validate_discovery_rbac,
};
use cupeler_core::ownership::{quiescence_owned_keys, strong_child_keys};
use cupeler_core::quiescence::{
    ObservationFrame, QuiescenceAttribution, QuiescenceVerdict, evaluate_quiescence,
    evaluate_quiescence_with_attribution,
};
use cupeler_core::sanitize::sanitize_snapshot;
use cupeler_sandbox::backend::{SandboxBackend, SandboxError, ShadowPollStatus};
use cupeler_sandbox::manifests::sandbox_namespace_name;
use cupeler_types::{
    ActiveAssayStatus, AssayMode, AssayVerdict, CupelPhase, CupelSpec, CupelStatus,
    RemediationActionKind,
};

pub use crate::port::{CIRCUIT_BROKEN_ANNOTATION, FENCED_BY_ANNOTATION};
use crate::port::{ClusterPort, FENCE_PLAN_ANNOTATION, PortError};
use shadow_assay::{
    ProvisionSandboxParams, QuiescentShadowCtx, collect_observable_gvrs, handle_quiescent_shadow,
    handle_terminal_poll, poll_active_assay, provision_sandbox, teardown_all_sandboxes,
    teardown_stale_sandboxes_from_list,
};
pub use status::build_assay_id;
use status::{
    ReconcileCtx, commit_and_teardown, finish_periodic, periodic, shadow_poll_interval_secs,
};
use target_control::{
    confirm_applied_pending_bounce, drive_active_fence, finalize_cupel, finish_interrupted_abort,
    finish_interrupted_completed_unfence, handle_circuit_breaker, handle_oscillation,
    lock_matches_spec, reconcile_pending_bounce, release_lock_and_spec_target,
    release_target_effects, resolve_unapplied_pending_bounce_budget,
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
/// Maximum serialized byte size of the `cupeler.org/fence-plan` annotation
/// (safely below Kubernetes' 256 KiB total-annotations ceiling).
pub const MAX_FENCE_PLAN_BYTES: usize = 128 * 1024;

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

fn has_ready_reason(st: &CupelStatus, reasons: &[&str]) -> bool {
    st.conditions
        .iter()
        .any(|c| c.type_ == "Ready" && reasons.contains(&c.reason.as_str()))
}

/// Upper bound on sampling requeue delay during `WaitingProdQuiescent` so
/// long `prodQuietPeriodSeconds` values stay comfortably below
/// `MAX_OBSERVATION_SCOPE_PROTECT_SECS` (900s), leaving >= 300s margin for
/// LIST latency and jitter.
pub(crate) const MAX_PROD_QUIESCENCE_POLL_SECS: u64 = 600;

pub(crate) fn prod_quiescence_poll_secs(
    quiet_period_secs: u64,
    verdict: &QuiescenceVerdict,
) -> u64 {
    let q = quiet_period_secs.max(1);
    let max_poll = (q / 2).clamp(1, MAX_PROD_QUIESCENCE_POLL_SECS);
    match verdict {
        QuiescenceVerdict::InsufficientSamples => max_poll,
        QuiescenceVerdict::Settling { elapsed_quiet_secs } => {
            q.saturating_sub(*elapsed_quiet_secs).max(1).min(max_poll)
        }
        _ => q,
    }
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
                        "TargetUnavailable",
                        "PostRemediationTargetUnavailable",
                        "UnauthorizedDiscoveryPolicy",
                        "DiscoveryIncomplete",
                        "MaxScrubOpsExceeded",
                        "ScrubUnauthorizedByTargetRbac",
                        "FencePlanTooLarge",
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

fn expanded_managers_would_oscillate(
    ctx: &ReconcileCtx<'_>,
    footprint: &DiscoveredFootprint,
    frames: &[ObservationFrame],
    extra_generics: &BTreeSet<String>,
) -> bool {
    let mut expanded = footprint.target_managers.clone();
    expanded.extend(extra_generics.iter().cloned());
    matches!(
        evaluate_quiescence(
            frames,
            ctx.cupel.spec.prod_quiet_period_seconds,
            PROD_OSCILLATION_CHURN_THRESHOLD,
            Some(&expanded),
            ctx.prev_last_rem_at,
        ),
        QuiescenceVerdict::SingleControllerHotLoop { .. }
            | QuiescenceVerdict::TwoControllerWriteWar { .. }
    )
}

/// Evaluates production quiescence, hot-loops, and two-controller write wars.
///
/// - Unambiguous `footprint.target_managers` are attributed across the entire
///   footprint.
/// - When the operator has a shadow-learned generic manager name (such as
///   kubebuilder's `"manager"`), attribution is scoped to objects demonstrably
///   owned by the target (`ChildOwnership::Strong` children plus owned keys
///   inside `status_output_scopes`).
/// - When no shadow assay has confirmed a manager yet (brand-new `Cupel` or
///   fresh target generation) and `spec.discovery.fieldManagers` is empty,
///   generic controller runtime manager names (excluding `kubectl`/`helm`) are
///   attributed strictly on `ChildOwnership::Strong` children so already-active
///   `"manager"` hot-loops/write wars do not deadlock before the first shadow
///   run, while keeping `status_output_scopes` gated on shadow confirmation.
/// - Before taking a full cluster snapshot to compute ownership, a zero-I/O
///   in-memory pre-check verifies that expanding attribution with the candidate
///   generic managers would actually yield an oscillation verdict on `frames`.
fn evaluate_prod_quiescence(
    ctx: &ReconcileCtx<'_>,
    footprint: &DiscoveredFootprint,
    frames: &[ObservationFrame],
    cluster: &impl ClusterPort,
) -> Result<QuiescenceVerdict, PortError> {
    let verdict = evaluate_quiescence(
        frames,
        ctx.cupel.spec.prod_quiet_period_seconds,
        PROD_OSCILLATION_CHURN_THRESHOLD,
        Some(&footprint.target_managers),
        ctx.prev_last_rem_at,
    );
    if matches!(verdict, QuiescenceVerdict::Settling { .. }) {
        let scoped_generics = footprint.scoped_generic_confirmed_managers();
        if !scoped_generics.is_empty() {
            if !expanded_managers_would_oscillate(ctx, footprint, frames, &scoped_generics) {
                return Ok(verdict);
            }
            let prod = cluster.snapshot_cluster(footprint, ctx.target_ns)?;
            let frame_keys = frames.iter().flat_map(|f| f.versions.keys());
            let owned_keys = quiescence_owned_keys(&prod, footprint, &ctx.cupel.spec, frame_keys);
            return Ok(evaluate_quiescence_with_attribution(
                frames,
                ctx.cupel.spec.prod_quiet_period_seconds,
                PROD_OSCILLATION_CHURN_THRESHOLD,
                &QuiescenceAttribution {
                    target_managers: Some(&footprint.target_managers),
                    scoped_generic_managers: Some(&scoped_generics),
                    scoped_owned_keys: Some(&owned_keys),
                },
                ctx.prev_last_rem_at,
            ));
        }
        if !footprint.has_confirmed_managers() && footprint.explicit_field_managers.is_empty() {
            let mut unconfirmed_generics = BTreeSet::new();
            for frame in frames {
                for sample in frame.versions.values() {
                    if let Some(m) = sample.last_manager.as_deref()
                        && is_generic_controller_manager(m)
                    {
                        unconfirmed_generics.insert(m.to_string());
                    }
                    for m in sample.field_owners.values() {
                        if is_generic_controller_manager(m) {
                            unconfirmed_generics.insert(m.clone());
                        }
                    }
                }
            }
            if !unconfirmed_generics.is_empty()
                && expanded_managers_would_oscillate(ctx, footprint, frames, &unconfirmed_generics)
            {
                let prod = cluster.snapshot_cluster(footprint, ctx.target_ns)?;
                let strong_keys = strong_child_keys(&prod, footprint, &ctx.cupel.spec);
                if !strong_keys.is_empty() {
                    return Ok(evaluate_quiescence_with_attribution(
                        frames,
                        ctx.cupel.spec.prod_quiet_period_seconds,
                        PROD_OSCILLATION_CHURN_THRESHOLD,
                        &QuiescenceAttribution {
                            target_managers: Some(&footprint.target_managers),
                            scoped_generic_managers: Some(&unconfirmed_generics),
                            scoped_owned_keys: Some(&strong_keys),
                        },
                        ctx.prev_last_rem_at,
                    ));
                }
            }
        }
    }
    Ok(verdict)
}

fn target_not_found_outcome(
    ctx: &ReconcileCtx<'_>,
    msg: &str,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    finish_periodic(
        ctx,
        ctx.rv,
        ctx.reset_status(CupelPhase::Inconclusive).ready(
            "False",
            "TargetNotFound",
            format!("target workload not found: {msg}"),
        ),
        cluster,
        sandboxes,
    )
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
    if let Err(errs) = validate_discovery_rbac(&target_info, &ctx.cupel.spec) {
        return Ok(Err(finish_periodic(
            ctx,
            ctx.rv,
            ctx.reset_status(CupelPhase::Inconclusive).ready(
                "False",
                "UnauthorizedDiscoveryPolicy",
                errs.join("; "),
            ),
            cluster,
            sandboxes,
        )?));
    }

    let footprint = discover_footprint(&target_info, &ctx.cupel.spec);
    if footprint.input_gvrs.is_empty()
        && footprint.output_gvrs.is_empty()
        && footprint.status_output_gvrs.is_empty()
        && ctx.cupel.spec.status_strip.is_empty()
    {
        return Ok(Err(finish_periodic(
            ctx,
            ctx.rv,
            ctx.reset_status(CupelPhase::Inconclusive)
                .wildcard_rbac(footprint.has_wildcard_rbac)
                .unversioned_crd(footprint.has_unversioned_custom_resources)
                .ready(
                    "False",
                    "DiscoveryIncomplete",
                    "discovered empty operator footprint; configure explicit discovery GVRs or statusStrip",
                ),
            cluster,
            sandboxes,
        )?));
    }

    Ok(Ok((target_info, footprint)))
}

/// Reconciles the [`cupeler_types::Cupel`] identified by `(ns, name)` using
/// `cluster` and `sandboxes`.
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

    // 1. Finalizer deletion path: guarantee zero leaked sandboxes, fences, or circuit-breakers.
    if cupel.metadata.deletion_timestamp.is_some() {
        let ctx = ReconcileCtx::from_cupel(&cupel, ns, name, now, 0);
        return finalize_cupel(&ctx, cluster, sandboxes);
    }

    // 1b. Discover active sandboxes once for this reconcile. If an owned namespace
    //     is incomplete or malformed, persist the highest readable run_seq to
    //     status.assay_run_counter BEFORE deleting its only durable record.
    let mut active_list = match sandboxes.active_sandboxes(ns, name) {
        Ok(list) => list,
        Err(err @ SandboxError::MalformedNamespace { max_run_seq, .. }) => {
            let prev_counter = cupel.status.as_ref().map_or(0, |s| s.assay_run_counter);
            let persisted_counter = if let Some(seq) = max_run_seq
                && seq > prev_counter
            {
                let mut status = cupel.status.clone().unwrap_or_default();
                status.assay_run_counter = seq;
                cluster.update_cupel_status(
                    ns,
                    name,
                    cupel.metadata.resource_version.as_deref(),
                    status,
                )?;
                true
            } else {
                false
            };
            let report = sandboxes.cleanup_unusable_sandboxes(ns, name)?;
            if report.deleted == 0 {
                return Err(PortError::Sandbox(err));
            }
            if persisted_counter {
                return Ok(ReconcileOutcome::RequeueImmediate);
            }
            sandboxes.active_sandboxes(ns, name)?
        }
        Err(err) => return Err(PortError::Sandbox(err)),
    };

    let max_active_run_seq = active_list.iter().map(|sb| sb.run_seq).max().unwrap_or(0);
    let mut ctx = ReconcileCtx::from_cupel(&cupel, ns, name, now, max_active_run_seq);

    // 2. Ensure our finalizer is present before touching external state.
    let mut finalizers = cupel.metadata.finalizers.clone().unwrap_or_default();
    if !finalizers.iter().any(|f| f == FINALIZER_NAME) {
        finalizers.push(FINALIZER_NAME.to_string());
        cluster.patch_cupel_finalizers(ns, name, ctx.rv, finalizers)?;
        return Ok(ReconcileOutcome::RequeueImmediate);
    }

    // 3. Validate semantic CupelSpec rules using authoritative namespace `ctx.ns`
    //    and release any previously locked target on invalid spec or retarget.
    if let Err(errs) = cupel.spec.validate(Some(ctx.ns)) {
        let token = format!("invalid-g{}", ctx.generation);
        release_lock_and_spec_target(&ctx, &token, cluster)?;
        let status = ctx
            .reset_status(CupelPhase::Inconclusive)
            .ready("False", "InvalidSpec", errs.join("; "))
            .build();
        return commit_and_teardown(
            &ctx,
            ctx.rv,
            status,
            ReconcileOutcome::AwaitChange,
            cluster,
            sandboxes,
        );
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
        active_list.clear();
    }

    // 4. Tear down sandboxes belonging to older Cupel generations.
    teardown_stale_sandboxes_from_list(sandboxes, &mut active_list, ctx.generation)?;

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

    // 5b. Finalize an aborted scrub or completed remediation whose target unfence already landed before a restart/conflict.
    if let Some(outcome) = finish_interrupted_abort(&ctx, &target_st, cluster, sandboxes)? {
        return Ok(outcome);
    }
    if let Some(outcome) =
        finish_interrupted_completed_unfence(&ctx, &target_st, cluster, sandboxes)?
    {
        return Ok(outcome);
    }

    // 5c. Confirm any already-applied BounceTargetPods token on the expected
    //     target UID *before* a sibling breaker or fence can overwrite status
    //     and drop `pendingBounce` without accounting for the attempt.
    if let Some(outcome) = confirm_applied_pending_bounce(&ctx, &target_st, cluster, sandboxes)? {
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
        let mut builder = ctx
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
            );
        if let Some(pending) = ctx.prev_pending_bounce {
            let (rem_gen, rem_attempts) =
                resolve_unapplied_pending_bounce_budget(&ctx, pending, &target_st);
            builder = builder
                .remediation_generation(rem_gen)
                .remediation_attempts(rem_attempts);
        }
        return commit_and_teardown(
            &ctx,
            ctx.rv,
            builder.build(),
            ReconcileOutcome::RequeueAfterSecs(cupel.spec.prod_quiet_period_seconds.max(1)),
            cluster,
            sandboxes,
        );
    }
    ctx.lock_verified_absent = true;

    // 6c. Issue or cancel any unapplied write-ahead BounceTargetPods intent now
    //     that no sibling fence or breaker holds control of the target.
    if let Some(outcome) = reconcile_pending_bounce(&ctx, &target_st, cluster, sandboxes)? {
        return Ok(outcome);
    }

    // 7. Terminal state idempotency while waiting for periodic re-assay deadline.
    //    Never short-circuit transient target-availability `Inconclusive` states
    //    once the target Deployment exists (`TargetNotFound`), its rollout now
    //    progresses (`TargetUnavailable`), or post-remediation full availability
    //    succeeds (`PostRemediationTargetUnavailable`), so both one-shot and
    //    periodic Cupels recover immediately on watch events without self-clearing
    //    a post-remediation timeout while pods remain unavailable.
    if !target_changed
        && let Some(st) = ctx.prev_status
        && st.observed_generation == Some(ctx.generation)
        && st.active_assay.is_none()
        && active_list.is_empty()
        && is_settled_for_generation(st, &cupel.spec, ctx.generation)
    {
        let recovered_target = has_ready_reason(st, &["TargetNotFound"])
            || (has_ready_reason(st, &["TargetUnavailable"]) && target_st.is_rollout_progressed())
            || (has_ready_reason(st, &["PostRemediationTargetUnavailable"])
                && target_st.is_rollout_complete());
        if !recovered_target {
            if cupel.spec.schedule_interval_seconds == 0 || has_ready_reason(st, &["InvalidSpec"]) {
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
    }

    // 8. Active-assay fast-path: poll sandbox without snapshotting prod until settled.
    if let Some(outcome) = poll_active_assay(&ctx, &active_list, &target_st, cluster, sandboxes)? {
        return Ok(outcome);
    }

    // 9. Target rollout readiness + fresh prod quiet period enforcement.
    //    - Inside a post-remediation settle window, require full availability
    //      (`is_rollout_complete`) before starting the fresh `prodQuietPeriodSeconds`
    //      window so newly restarted pods finish coming up.
    //    - Outside a post-remediation window, require only that the rollout has
    //      progressed (`is_rollout_progressed`: observed generation, updated pods,
    //      no surge/terminating pods) so a partially degraded or crash-looping
    //      operator can still be assayed.
    //    - Bound any rollout wait by `maxSettleTimeoutSeconds`, emitting
    //      `Inconclusive` (`PostRemediationTargetUnavailable` for post-remediation
    //      availability timeouts, `TargetUnavailable` otherwise) with a periodic
    //      deadline if exceeded. On subsequent periodic re-checks while the target
    //      still fails `is_rollout_progressed()`, stay in `TargetUnavailable`
    //      instead of flapping back into a fresh `WaitingTargetRollout` window.
    let in_post_remediation_rollout = ctx.prev_last_rem_at.is_some()
        && matches!(
            ctx.prev_ready_reason(),
            Some(
                "WaitingPostRemediationSettle"
                    | "WaitingPostRemediationRollout"
                    | "CircuitBreakerRearmed"
                    | "FenceCancelled"
            )
        );
    let target_ready = if in_post_remediation_rollout {
        target_st.is_rollout_complete()
    } else {
        target_st.is_rollout_progressed()
    };
    if !target_ready {
        let wait_started = ctx.prev_rollout_wait_started_at.unwrap_or(now);
        let wait_budget = cupel.spec.max_settle_timeout_seconds.max(1);
        let already_unavailable = !in_post_remediation_rollout
            && !target_changed
            && ctx.prev_status.and_then(|s| s.observed_generation) == Some(ctx.generation)
            && matches!(
                ctx.prev_ready_reason(),
                Some("TargetUnavailable" | "PostRemediationTargetUnavailable")
            );
        if already_unavailable || now.saturating_sub(wait_started) >= wait_budget {
            let (reason, msg) = if in_post_remediation_rollout {
                (
                    "PostRemediationTargetUnavailable",
                    format!(
                        "target Deployment did not become fully available within {wait_budget}s after remediation"
                    ),
                )
            } else {
                (
                    "TargetUnavailable",
                    format!(
                        "target Deployment rollout did not finish progressing within {wait_budget}s"
                    ),
                )
            };
            return finish_periodic(
                &ctx,
                ctx.rv,
                ctx.status(CupelPhase::Inconclusive)
                    .observed_generation(Some(ctx.generation))
                    .snapshot_invalidations(0)
                    .last_remediation_at(None)
                    .rollout_wait_started_at(None)
                    .ready("False", reason, msg),
                cluster,
                sandboxes,
            );
        }
        let rollout_reason = if in_post_remediation_rollout {
            "WaitingPostRemediationRollout"
        } else {
            "WaitingTargetRollout"
        };
        let mut builder = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .snapshot_invalidations(ctx.prev_snapshot_invalidations)
            .rollout_wait_started_at(Some(wait_started))
            .ready(
                "False",
                rollout_reason,
                "waiting for target Deployment rollout and old pod termination to finish",
            );
        if in_post_remediation_rollout {
            builder = builder.last_remediation_at(Some(now));
        }
        let remaining = wait_started.saturating_add(wait_budget).saturating_sub(now);
        let requeue = remaining
            .min(cupel.spec.prod_quiet_period_seconds.max(1))
            .max(1);
        return commit_and_teardown(
            &ctx,
            ctx.rv,
            builder.build(),
            ReconcileOutcome::RequeueAfterSecs(requeue),
            cluster,
            sandboxes,
        );
    }
    if let Some(rem_ts) = ctx.prev_last_rem_at {
        let effective_rem_ts = if in_post_remediation_rollout {
            now
        } else {
            rem_ts
        };
        let quiet_due = effective_rem_ts.saturating_add(cupel.spec.prod_quiet_period_seconds);
        if now < quiet_due {
            let status = ctx
                .status(CupelPhase::WaitingProdQuiescent)
                .snapshot_invalidations(ctx.prev_snapshot_invalidations)
                .last_remediation_at(Some(effective_rem_ts))
                .ready(
                    "False",
                    "WaitingPostRemediationQuiet",
                    "waiting for post-remediation prodQuietPeriodSeconds window",
                )
                .build();
            return commit_and_teardown(
                &ctx,
                ctx.rv,
                status,
                ReconcileOutcome::RequeueAfterSecs((quiet_due - now).max(1)),
                cluster,
                sandboxes,
            );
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
    let frames = cluster.observation_frames_with_quiet_period(
        ctx.target_ns,
        &cupel.spec.target_ref,
        &footprint,
        ctx.prev_last_rem_at,
        cupel.spec.prod_quiet_period_seconds,
    )?;
    let verdict = evaluate_prod_quiescence(&ctx, &footprint, &frames, cluster)?;

    match verdict {
        QuiescenceVerdict::InsufficientSamples | QuiescenceVerdict::Settling { .. } => {
            let requeue_secs =
                prod_quiescence_poll_secs(cupel.spec.prod_quiet_period_seconds, &verdict);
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
            commit_and_teardown(
                &ctx,
                ctx.rv,
                status,
                ReconcileOutcome::RequeueAfterSecs(requeue_secs),
                cluster,
                sandboxes,
            )
        }
        QuiescenceVerdict::SingleControllerHotLoop { .. }
        | QuiescenceVerdict::TwoControllerWriteWar { .. } => handle_oscillation(
            &ctx,
            &target_st,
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
            let seed = Arc::new(sanitize_snapshot(&prod, &footprint, &cupel.spec));
            let snapshot_digest = seed.digest();
            let confirmed_field_managers: Vec<String> =
                footprint.confirmed_field_managers.iter().cloned().collect();

            let existing_match = active_list.iter().find(|sb| {
                sb.started_generation == ctx.generation
                    && sb.snapshot_digest == snapshot_digest
                    && sb.target_uid == target_st.uid
                    && sb.target_generation == target_st.generation
            });

            let (assay_id, sandbox_namespace, run_seq) = if let Some(sb) = existing_match {
                let recovered_seq = sb.run_seq.max(ctx.floor_run_seq).max(1);
                (
                    sb.assay_id.clone(),
                    sb.sandbox_namespace.clone(),
                    recovered_seq,
                )
            } else {
                if !active_list.is_empty() {
                    teardown_all_sandboxes(sandboxes, ns, name)?;
                }
                let run_seq = ctx.floor_run_seq.saturating_add(1);
                let assay_id = build_assay_id(&cupel, ns, name, ctx.generation, run_seq);
                let sandbox_namespace = sandbox_namespace_name(&assay_id);
                if let Some(early) = provision_sandbox(
                    &ctx,
                    ProvisionSandboxParams {
                        assay_id: &assay_id,
                        run_seq,
                        sandbox_namespace: &sandbox_namespace,
                        target_st: &target_st,
                        snapshot_digest: &snapshot_digest,
                        seed: Arc::clone(&seed),
                        observable_gvrs: collect_observable_gvrs(&footprint),
                        rv: ctx.rv,
                        has_wildcard_rbac: footprint.has_wildcard_rbac,
                        has_unversioned_crd: footprint.has_unversioned_custom_resources,
                    },
                    cluster,
                    sandboxes,
                )? {
                    return Ok(early);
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
                status @ (ShadowPollStatus::TimedOut { .. } | ShadowPollStatus::Failed { .. }) => {
                    handle_terminal_poll(
                        &ctx,
                        shadow_assay::TerminalPollCtx {
                            assay_id,
                            run_seq,
                            status,
                            has_wildcard_rbac: footprint.has_wildcard_rbac,
                            has_unversioned_crd: footprint.has_unversioned_custom_resources,
                        },
                        cluster,
                        sandboxes,
                    )
                }
                ShadowPollStatus::Quiescent(shadow_snap) => handle_quiescent_shadow(
                    QuiescentShadowCtx {
                        ctx: &ctx,
                        target_st: &target_st,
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
