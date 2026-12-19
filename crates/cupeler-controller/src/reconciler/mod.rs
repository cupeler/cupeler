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

use std::sync::Arc;

use cupeler_core::discovery::{
    ControllerTargetInfo, DiscoveredFootprint, discover_footprint, validate_discovery_rbac,
};
use cupeler_core::quiescence::{QuiescenceVerdict, evaluate_quiescence};
use cupeler_core::sanitize::sanitize_snapshot;
use cupeler_sandbox::backend::{SandboxBackend, ShadowPollStatus};
use cupeler_sandbox::manifests::sandbox_namespace_name;
use cupeler_types::{
    ActiveAssayStatus, AssayMode, AssayVerdict, CupelPhase, CupelSpec, CupelStatus,
    RemediationActionKind,
};

pub use crate::port::{CIRCUIT_BROKEN_ANNOTATION, FENCED_BY_ANNOTATION};
use crate::port::{ClusterPort, FENCE_PLAN_ANNOTATION, PortError};
use shadow_assay::{
    ProvisionSandboxParams, QuiescentShadowCtx, handle_quiescent_shadow, handle_terminal_poll,
    poll_active_assay, provision_sandbox, teardown_all_sandboxes, teardown_stale_sandboxes,
};
pub use status::build_assay_id;
use status::{ReconcileCtx, next_schedule_deadline, periodic, shadow_poll_interval_secs};
use target_control::{
    confirm_applied_pending_bounce, drive_active_fence, finalize_cupel, finish_interrupted_abort,
    handle_circuit_breaker, handle_oscillation, lock_matches_spec, reconcile_pending_bounce,
    release_lock_and_spec_target, release_target_effects,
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

fn target_not_found_outcome(
    ctx: &ReconcileCtx<'_>,
    msg: &str,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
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
        .last_remediation_assay_id(None)
        .last_remediation_outcome(None)
        .wildcard_rbac(false)
        .unversioned_crd(false)
        .ready(
            "False",
            "TargetNotFound",
            format!("target workload not found: {msg}"),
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
            .last_remediation_assay_id(None)
            .last_remediation_outcome(None)
            .wildcard_rbac(false)
            .unversioned_crd(false)
            .ready("False", "UnauthorizedDiscoveryPolicy", errs.join("; "))
            .build();
        cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;
        teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
        return Ok(Err(periodic(
            ctx.now,
            deadline,
            ctx.cupel.spec.schedule_interval_seconds,
        )));
    }

    let footprint = discover_footprint(&target_info, &ctx.cupel.spec);
    if footprint.input_gvrs.is_empty()
        && footprint.output_gvrs.is_empty()
        && footprint.status_output_gvrs.is_empty()
        && ctx.cupel.spec.status_strip.is_empty()
    {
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
            .last_remediation_assay_id(None)
            .last_remediation_outcome(None)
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
        return Ok(Err(periodic(
            ctx.now,
            deadline,
            ctx.cupel.spec.schedule_interval_seconds,
        )));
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
    let max_active_run_seq = sandboxes
        .active_sandboxes(ns, name)
        .into_iter()
        .map(|sb| sb.run_seq)
        .max()
        .unwrap_or(0);
    let mut ctx = ReconcileCtx::from_cupel(&cupel, ns, name, now, max_active_run_seq);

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

    // 3. Validate semantic CupelSpec rules using authoritative namespace `ctx.ns`
    //    and release any previously locked target on invalid spec or retarget.
    if let Err(errs) = cupel.spec.validate(Some(ctx.ns)) {
        let token = format!("invalid-g{}", ctx.generation);
        release_lock_and_spec_target(&ctx, &token, cluster)?;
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
            .last_remediation_assay_id(None)
            .last_remediation_outcome(None)
            .wildcard_rbac(false)
            .unversioned_crd(false)
            .ready("False", "InvalidSpec", errs.join("; "))
            .build();
        cluster.update_cupel_status(ns, name, ctx.rv, status)?;
        teardown_all_sandboxes(sandboxes, ns, name)?;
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

    // 5b. Finalize an aborted scrub whose target unfence already landed before a restart/conflict.
    if let Some(outcome) = finish_interrupted_abort(&ctx, cluster, sandboxes)? {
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
        teardown_all_sandboxes(sandboxes, ns, name)?;
        return Ok(ReconcileOutcome::RequeueAfterSecs(
            cupel.spec.prod_quiet_period_seconds.max(1),
        ));
    }
    ctx.lock_verified_absent = true;

    // 6c. Issue or cancel any unapplied write-ahead BounceTargetPods intent now
    //     that no sibling fence or breaker holds control of the target.
    if let Some(outcome) = reconcile_pending_bounce(&ctx, &target_st, cluster, sandboxes)? {
        return Ok(outcome);
    }

    // 7. Terminal state idempotency while waiting for periodic re-assay deadline.
    let active_sandboxes = sandboxes.active_sandboxes(ns, name);
    if !target_changed
        && let Some(st) = ctx.prev_status
        && st.observed_generation == Some(ctx.generation)
        && st.active_assay.is_none()
        && active_sandboxes.is_empty()
        && is_settled_for_generation(st, &cupel.spec, ctx.generation)
    {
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

    // 8. Active-assay fast-path: poll sandbox without snapshotting prod until settled.
    if let Some(outcome) = poll_active_assay(&ctx, &target_st, cluster, sandboxes)? {
        return Ok(outcome);
    }

    // 9. Post-remediation rollout readiness + fresh prod quiet period enforcement.
    //    Refresh `last_remediation_at_secs` until rollout AND old-pod termination
    //    complete, and start the full `prodQuietPeriodSeconds` window on the first
    //    observed complete rollout (leaving a post-restart settle state) without
    //    resetting the anchor on later `WaitingProdQuiescent` polls or scheduled
    //    re-assays. Persist `floor_run_seq` in status BEFORE tearing down any
    //    unrecorded orphan sandboxes so `assayRunCounter` never regresses on error.
    if !target_st.is_rollout_complete() {
        let mut builder = ctx
            .status(CupelPhase::WaitingProdQuiescent)
            .snapshot_invalidations(ctx.prev_snapshot_invalidations)
            .ready(
                "False",
                "WaitingTargetRollout",
                "waiting for target Deployment rollout and old pod termination to finish",
            );
        if ctx.prev_last_rem_at.is_some() {
            builder = builder.last_remediation_at(Some(now));
        }
        cluster.update_cupel_status(ns, name, ctx.rv, builder.build())?;
        teardown_all_sandboxes(sandboxes, ns, name)?;
        return Ok(ReconcileOutcome::RequeueAfterSecs(
            cupel.spec.prod_quiet_period_seconds.max(1),
        ));
    }
    if let Some(rem_ts) = ctx.prev_last_rem_at {
        let effective_rem_ts = if matches!(
            ctx.prev_ready_reason(),
            Some(
                "WaitingPostRemediationSettle"
                    | "WaitingTargetRollout"
                    | "CircuitBreakerRearmed"
                    | "FenceCancelled"
            )
        ) {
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
            cluster.update_cupel_status(ns, name, ctx.rv, status)?;
            teardown_all_sandboxes(sandboxes, ns, name)?;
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
            teardown_all_sandboxes(sandboxes, ns, name)?;
            Ok(ReconcileOutcome::RequeueAfterSecs(
                cupel.spec.prod_quiet_period_seconds.max(1),
            ))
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
            let seed = Arc::new(sanitize_snapshot(
                &prod,
                &footprint,
                &cupel.spec,
                ctx.target_ns,
            ));
            let snapshot_digest = seed.digest();
            let confirmed_field_managers: Vec<String> =
                footprint.confirmed_field_managers.iter().cloned().collect();

            let active_sandboxes = sandboxes.active_sandboxes(ns, name);
            let existing_match = active_sandboxes.into_iter().find(|sb| {
                sb.started_generation == ctx.generation
                    && sb.snapshot_digest == snapshot_digest
                    && sb.target_uid == target_st.uid
                    && sb.target_generation == target_st.generation
            });

            let (assay_id, sandbox_namespace, run_seq) = if let Some(sb) = existing_match {
                let recovered_seq = sb.run_seq.max(ctx.floor_run_seq).max(1);
                (sb.assay_id, sb.sandbox_namespace, recovered_seq)
            } else {
                teardown_all_sandboxes(sandboxes, ns, name)?;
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
