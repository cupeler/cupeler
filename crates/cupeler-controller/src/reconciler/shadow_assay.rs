//! Scratch sandbox provisioning, polling, invalidation, field-manager
//! refinement, diffing, and divergence remediation initiation for
//! [`super::reconcile_cupel`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use cupeler_core::diff::diff_observables_with_shadow_writes;
use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint};
use cupeler_core::ownership::observe_shadow_writes;
use cupeler_core::quiescence::QuiescenceVerdict;
use cupeler_core::remediate::{RemediationStep, plan_divergence_remediation};
use cupeler_core::sanitize::{SanitizedSeed, sanitize_snapshot};
use cupeler_core::snapshot::{ClusterSnapshot, FieldPathSegment};
use cupeler_sandbox::backend::{
    ActiveSandboxInfo, SandboxBackend, SandboxError, SandboxRequest, ShadowPollStatus,
};
use cupeler_sandbox::manifests::sandbox_namespace_name;
use cupeler_types::{
    ActiveAssayStatus, AssaySummary, AssayVerdict, CupelPhase, DriftClass, ObjectKey,
    RemediationActionKind,
};

use super::status::{
    ReconcileCtx, build_assay_id, commit_and_teardown, finish_periodic,
    preserved_managers_across_restart, shadow_poll_interval_secs,
};
use super::target_control::{
    BounceCompletion, TargetControlConflict, commit_bounce_completion, handle_oscillation,
    wait_sibling_target_control,
};
use super::{
    MAX_FENCE_PLAN_BYTES, MAX_SNAPSHOT_INVALIDATIONS, ReconcileOutcome, evaluate_prod_quiescence,
    inspect_and_discover,
};
use crate::port::{
    ClusterPort, PersistedFencePlan, PersistedScrubAction, PortError, TargetExpectedRevision,
    TargetWorkloadStatus,
};

/// Lists active sandboxes for `(ns, name)`. When a live owned namespace is
/// incomplete or malformed, attempts cleanup via
/// [`SandboxBackend::cleanup_unusable_sandboxes`] and re-lists; fails closed
/// when cleanup deletes nothing or fails so finalizers are never dropped early.
pub(super) fn list_active_sandboxes_with_cleanup(
    sandboxes: &mut impl SandboxBackend,
    ns: &str,
    name: &str,
) -> Result<(Vec<ActiveSandboxInfo>, Option<u64>), PortError> {
    match sandboxes.active_sandboxes(ns, name) {
        Ok(list) => Ok((list, None)),
        Err(err @ SandboxError::MalformedNamespace { .. }) => {
            let report = sandboxes.cleanup_unusable_sandboxes(ns, name)?;
            if report.deleted == 0 {
                return Err(PortError::Sandbox(err));
            }
            let list = sandboxes.active_sandboxes(ns, name)?;
            Ok((list, report.max_run_seq))
        }
        Err(err) => Err(PortError::Sandbox(err)),
    }
}

pub(super) fn teardown_all_sandboxes(
    sandboxes: &mut impl SandboxBackend,
    ns: &str,
    name: &str,
) -> Result<(), PortError> {
    let (active, _) = list_active_sandboxes_with_cleanup(sandboxes, ns, name)?;
    for sb in active {
        sandboxes.teardown_sandbox(&sb.assay_id)?;
    }
    Ok(())
}

/// Tears down any sandboxes in `active` belonging to a `Cupel` generation
/// other than `current_gen` and retains the rest without re-listing.
pub(super) fn teardown_stale_sandboxes_from_list(
    sandboxes: &mut impl SandboxBackend,
    active: &mut Vec<ActiveSandboxInfo>,
    current_gen: i64,
) -> Result<(), PortError> {
    let stale_ids: Vec<String> = active
        .iter()
        .filter(|sb| sb.started_generation != current_gen)
        .map(|sb| sb.assay_id.clone())
        .collect();
    for id in stale_ids {
        sandboxes.teardown_sandbox(&id)?;
    }
    active.retain(|sb| sb.started_generation == current_gen);
    Ok(())
}

pub(super) struct TerminalAssayOutcome<'a> {
    pub(super) assay_id: String,
    pub(super) run_seq: u64,
    pub(super) verdict: AssayVerdict,
    pub(super) reason: &'a str,
    pub(super) message: String,
    pub(super) drift_class: Option<DriftClass>,
    pub(super) rv: Option<&'a str>,
    pub(super) has_wildcard_rbac: bool,
    pub(super) has_unversioned_crd: bool,
}

pub(super) fn finish_timeout_or_failure(
    ctx: &ReconcileCtx<'_>,
    outcome: TerminalAssayOutcome<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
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
    finish_periodic(
        ctx,
        outcome.rv,
        ctx.status(phase)
            .observed_generation(Some(ctx.generation))
            .run_seq(outcome.run_seq)
            .snapshot_invalidations(0)
            .observed_field_managers(Vec::new())
            .last_assay(Some(summary))
            .last_remediation_at(None)
            .wildcard_rbac(outcome.has_wildcard_rbac)
            .unversioned_crd(outcome.has_unversioned_crd)
            .ready("False", outcome.reason, &outcome.message),
        cluster,
        sandboxes,
    )
}

pub(super) fn collect_observable_gvrs(
    footprint: &DiscoveredFootprint,
) -> BTreeSet<cupeler_types::GvrSelector> {
    footprint
        .input_gvrs
        .iter()
        .chain(footprint.output_gvrs.iter())
        .chain(footprint.status_output_gvrs.iter())
        .cloned()
        .collect()
}

pub(super) struct ProvisionSandboxParams<'a> {
    pub(super) assay_id: &'a str,
    pub(super) run_seq: u64,
    pub(super) sandbox_namespace: &'a str,
    pub(super) target_st: &'a TargetWorkloadStatus,
    pub(super) snapshot_digest: &'a str,
    pub(super) seed: Arc<SanitizedSeed>,
    pub(super) observable_gvrs: BTreeSet<cupeler_types::GvrSelector>,
    pub(super) rv: Option<&'a str>,
    pub(super) has_wildcard_rbac: bool,
    pub(super) has_unversioned_crd: bool,
}

/// Provisions a sandbox from `params`, converting deterministic manifest/seed
/// failures into a terminal [`CupelPhase::Inconclusive`] (`SandboxFailed`)
/// outcome while surfacing transient errors to the caller.
pub(super) fn provision_sandbox(
    ctx: &ReconcileCtx<'_>,
    params: ProvisionSandboxParams<'_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<Option<ReconcileOutcome>, PortError> {
    let target_deployment = cluster.target_deployment(ctx.target_ns, &ctx.cupel.spec.target_ref)?;
    if let Some(dep) = &target_deployment {
        let dep_uid = dep.metadata.uid.as_deref();
        let dep_gen = dep.metadata.generation.unwrap_or(1).max(1);
        if dep_uid != Some(params.target_st.uid.as_str()) || dep_gen != params.target_st.generation
        {
            return Err(PortError::Conflict(format!(
                "target {}/{} changed before sandbox provisioning: expected uid={} generation={}, actual uid={dep_uid:?} generation={dep_gen}",
                ctx.target_ns,
                ctx.cupel.spec.target_ref.name,
                params.target_st.uid,
                params.target_st.generation
            )));
        }
    }
    let crd_gvrs = cupeler_sandbox::kube_backend::compute_effective_gvrs(
        &params.observable_gvrs,
        &params.seed,
    );
    let crds = match cluster.crd_manifests_for_gvrs(&crd_gvrs) {
        Ok(crds) => crds,
        Err(PortError::Sandbox(SandboxError::InvalidManifest(msg))) => {
            return finish_timeout_or_failure(
                ctx,
                TerminalAssayOutcome {
                    assay_id: params.assay_id.to_string(),
                    run_seq: params.run_seq,
                    verdict: AssayVerdict::SandboxFailed,
                    reason: "SandboxFailed",
                    message: msg,
                    drift_class: None,
                    rv: params.rv,
                    has_wildcard_rbac: params.has_wildcard_rbac,
                    has_unversioned_crd: params.has_unversioned_crd,
                },
                cluster,
                sandboxes,
            )
            .map(Some);
        }
        Err(err) => return Err(err),
    };

    let req = SandboxRequest {
        assay_id: params.assay_id.to_string(),
        run_seq: params.run_seq,
        sandbox_namespace: params.sandbox_namespace.to_string(),
        cupel_ns: ctx.ns.to_string(),
        cupel_name: ctx.name.to_string(),
        started_generation: ctx.generation,
        target_uid: params.target_st.uid.clone(),
        target_generation: params.target_st.generation,
        snapshot_digest: params.snapshot_digest.to_string(),
        seed: params.seed,
        observable_gvrs: params.observable_gvrs,
        images: ctx.cupel.spec.sandbox.clone(),
        pod_overrides: ctx.cupel.spec.pod_overrides.clone(),
        target_deployment,
        crds,
        oracle_quiet_period_secs: ctx.cupel.spec.oracle_quiet_period_seconds,
        max_settle_timeout_secs: ctx.cupel.spec.max_settle_timeout_seconds,
    };
    if let Err(err) = sandboxes.ensure_sandbox(req) {
        match err {
            SandboxError::MissingNamespace(msg) | SandboxError::InvalidManifest(msg) => {
                return finish_timeout_or_failure(
                    ctx,
                    TerminalAssayOutcome {
                        assay_id: params.assay_id.to_string(),
                        run_seq: params.run_seq,
                        verdict: AssayVerdict::SandboxFailed,
                        reason: "SandboxFailed",
                        message: msg,
                        drift_class: None,
                        rv: params.rv,
                        has_wildcard_rbac: params.has_wildcard_rbac,
                        has_unversioned_crd: params.has_unversioned_crd,
                    },
                    cluster,
                    sandboxes,
                )
                .map(Some);
            }
            other => return Err(PortError::Sandbox(other)),
        }
    }
    Ok(None)
}

fn non_explicit_confirmed_managers(footprint: &DiscoveredFootprint) -> Vec<String> {
    footprint
        .confirmed_field_managers
        .iter()
        .filter(|m| !footprint.explicit_field_managers.contains(*m))
        .cloned()
        .collect()
}

struct QuiescentAssayData<'a> {
    assay_id: String,
    run_seq: u64,
    target_st: &'a TargetWorkloadStatus,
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
            RemediationStep::ScrubOrphanedObject { key, .. }
                if !target_info.can_delete_object(key) =>
            {
                return Some(format!("target ServiceAccount cannot delete {key}"));
            }
            RemediationStep::ScrubStaleStatus { key, .. } if !target_info.can_strip_status(key) => {
                return Some(format!(
                    "target ServiceAccount cannot update/patch status on {key}"
                ));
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
        let summary = AssaySummary::new(
            data.assay_id,
            ctx.generation,
            AssayVerdict::Pass,
            None,
            Some(RemediationActionKind::None),
            Vec::new(),
            Some("prod matches clean-start shadow observable".into()),
        );
        return finish_periodic(
            ctx,
            ctx.rv,
            ctx.status(CupelPhase::Converged)
                .observed_generation(Some(ctx.generation))
                .run_seq(data.run_seq)
                .snapshot_invalidations(0)
                .observed_field_managers(data.observed_managers)
                .last_assay(Some(summary))
                .last_remediation_at(None)
                .remediation_generation(None)
                .remediation_attempts(0)
                .last_remediation_assay_id(None)
                .last_remediation_outcome(None)
                .wildcard_rbac(data.footprint.has_wildcard_rbac)
                .unversioned_crd(data.footprint.has_unversioned_custom_resources)
                .ready(
                    "True",
                    "Converged",
                    "prod matches clean-start shadow observable",
                ),
            cluster,
            sandboxes,
        );
    }

    let plan = plan_divergence_remediation(
        &divergences,
        data.seed,
        data.prod,
        data.footprint,
        &ctx.cupel.spec,
    );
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

    let fence_pause = plan.executable_steps.iter().find_map(|step| match step {
        RemediationStep::FenceTarget { pause_annotation } => Some(pause_annotation.clone()),
        _ => None,
    });
    let fence_plan_json =
        if fence_pause.is_some() && !exhausted && !exceeds_cap && unauthorized_scrub.is_none() {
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
            // Kubernetes increments Deployment `metadata.generation` on both
            // `spec` and `metadata.annotations` changes. `shadow_assay` only
            // writes brand-new fences (active fences are handled earlier by
            // `drive_active_fence`), so even an already-zero-replica Deployment
            // receives new fence annotations and advances its generation.
            let post_fence_target_generation = data.target_st.generation.max(1).saturating_add(1);
            serde_json::to_string(&PersistedFencePlan {
                assay_id: Some(data.assay_id.clone()),
                scrub_completed: scrub_actions.is_empty(),
                actions: scrub_actions,
                generation: Some(ctx.generation),
                fenced_at_secs: Some(ctx.now),
                target_uid: Some(data.target_st.uid.clone()),
                target_generation: Some(post_fence_target_generation),
            })
            .ok()
        } else {
            None
        };
    let fence_plan_too_large = fence_pause.is_some()
        && !exhausted
        && !exceeds_cap
        && unauthorized_scrub.is_none()
        && fence_plan_json
            .as_ref()
            .is_none_or(|json| json.len() > MAX_FENCE_PLAN_BYTES);

    if plan.executable_steps.is_empty()
        || exhausted
        || exceeds_cap
        || unauthorized_scrub.is_some()
        || fence_plan_too_large
    {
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
        } else if fence_plan_too_large {
            let bytes = fence_plan_json.as_ref().map_or(0, String::len);
            (
                "FencePlanTooLarge",
                format!(
                    "serialized fence plan ({bytes} bytes) exceeds safe annotation limit ({MAX_FENCE_PLAN_BYTES} bytes); reporting divergence without fencing"
                ),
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
        return finish_periodic(
            ctx,
            ctx.rv,
            ctx.status(CupelPhase::Diverged)
                .observed_generation(Some(ctx.generation))
                .run_seq(data.run_seq)
                .snapshot_invalidations(0)
                .observed_field_managers(data.observed_managers)
                .last_assay(Some(summary))
                .last_remediation_at(None)
                .remediation_generation(rem_gen)
                .remediation_attempts(rem_attempts)
                .wildcard_rbac(data.footprint.has_wildcard_rbac)
                .unversioned_crd(data.footprint.has_unversioned_custom_resources)
                .ready("False", reason, &message),
            cluster,
            sandboxes,
        );
    }

    let expected_rev = TargetExpectedRevision::from_status(data.target_st);
    if let Some(pause_annotation) = fence_pause {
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
            &expected_rev,
            &pause_annotation,
            Some(&ctx.owner_tag),
            fence_plan_json.as_deref(),
        ) {
            Ok(()) => {
                teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
                return Ok(ReconcileOutcome::RequeueImmediate);
            }
            Err(PortError::Conflict(msg)) => {
                return wait_sibling_target_control(
                    ctx,
                    TargetControlConflict {
                        run_seq: Some(data.run_seq),
                        summary,
                        rv: updated.metadata.resource_version.as_deref(),
                        has_wildcard_rbac: data.footprint.has_wildcard_rbac,
                        has_unversioned_crd: data.footprint.has_unversioned_custom_resources,
                        remediation_attempts_override: None,
                        detail: msg,
                    },
                    cluster,
                    sandboxes,
                );
            }
            Err(err) => return Err(err),
        }
    }

    let has_bounce = plan
        .executable_steps
        .iter()
        .any(|step| matches!(step, RemediationStep::BounceTargetPods));
    let next_attempts = attempts_for_gen.saturating_add(1);
    let receipt_assay_id = data.assay_id.clone();
    let summary = AssaySummary::new(
        data.assay_id,
        ctx.generation,
        AssayVerdict::Diverged,
        plan.drift_class,
        Some(plan.recommended_action),
        divergences,
        Some("remediated divergence; preparing verification assay".into()),
    );

    let mut post_bounce_rv = ctx.cupel.metadata.resource_version.clone();
    let observed_for_post_bounce = data.observed_managers.clone();
    if has_bounce {
        let pending = cupeler_types::PendingBounceStatus {
            assay_id: receipt_assay_id.clone(),
            generation: ctx.generation,
            target_uid: data.target_st.uid.clone(),
            target_generation: data.target_st.generation,
            attempt_number: next_attempts,
        };
        let pre_bounce_status = ctx
            .status(CupelPhase::Remediating)
            .run_seq(data.run_seq)
            .snapshot_invalidations(0)
            .observed_field_managers(data.observed_managers)
            .last_assay(Some(summary.clone()))
            .target_lock(None)
            .pending_bounce(Some(pending))
            .last_remediation_at(None)
            .remediation_generation(Some(ctx.generation))
            .remediation_attempts(next_attempts)
            .wildcard_rbac(data.footprint.has_wildcard_rbac)
            .unversioned_crd(data.footprint.has_unversioned_custom_resources)
            .ready(
                "False",
                "BouncingTarget",
                "persisting pending bounce intent before restarting target pods",
            )
            .build();
        let updated = cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, pre_bounce_status)?;
        post_bounce_rv = updated.metadata.resource_version;

        match cluster.bounce_target_pods(
            ctx.target_ns,
            &ctx.cupel.spec.target_ref,
            &expected_rev,
            &receipt_assay_id,
        ) {
            Ok(()) => {}
            Err(PortError::Conflict(msg)) => {
                let mut conflict_summary = summary;
                conflict_summary.message =
                    Some(format!("target workload changed before pod bounce: {msg}"));
                let refunded_gen = (attempts_for_gen > 0).then_some(ctx.generation);
                return wait_sibling_target_control(
                    ctx,
                    TargetControlConflict {
                        run_seq: Some(data.run_seq),
                        summary: conflict_summary,
                        rv: post_bounce_rv.as_deref(),
                        has_wildcard_rbac: data.footprint.has_wildcard_rbac,
                        has_unversioned_crd: data.footprint.has_unversioned_custom_resources,
                        remediation_attempts_override: Some((refunded_gen, attempts_for_gen)),
                        detail: msg,
                    },
                    cluster,
                    sandboxes,
                );
            }
            Err(err) => return Err(err),
        }
    }

    let preserved_managers = if has_bounce {
        cluster
            .target_workload_status(ctx.target_ns, &ctx.cupel.spec.target_ref)
            .ok()
            .and_then(|post_st| {
                preserved_managers_across_restart(
                    &observed_for_post_bounce,
                    Some(data.target_st.uid.as_str()),
                    Some(data.target_st.generation),
                    &post_st,
                )
            })
    } else if !observed_for_post_bounce.is_empty() {
        Some((
            observed_for_post_bounce,
            data.target_st.uid.clone(),
            data.target_st.generation,
        ))
    } else {
        None
    };

    commit_bounce_completion(
        ctx,
        BounceCompletion {
            run_seq: Some(data.run_seq),
            rv: post_bounce_rv.as_deref(),
            pending_generation: ctx.generation,
            assay_id: receipt_assay_id,
            attempt_number: next_attempts,
            summary: Some(summary),
            preserved_managers,
            has_wildcard_rbac: data.footprint.has_wildcard_rbac,
            has_unversioned_crd: data.footprint.has_unversioned_custom_resources,
            message: "bounced target pods; waiting for rollout and post-remediation quiet window",
        },
        cluster,
        sandboxes,
    )
}

pub(super) fn invalidate_active_sandbox(
    ctx: &ReconcileCtx<'_>,
    assay_id: &str,
    run_seq: u64,
    detail: &str,
    clear_observed_managers: bool,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let count = ctx.prev_snapshot_invalidations.saturating_add(1);
    if count >= MAX_SNAPSHOT_INVALIDATIONS {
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
        let mut builder = ctx
            .status(CupelPhase::Inconclusive)
            .observed_generation(Some(ctx.generation))
            .run_seq(run_seq)
            .last_assay(Some(summary))
            .snapshot_invalidations(0)
            .snapshot_changed(Some((count, detail.to_string())))
            .last_remediation_at(None)
            .ready("False", "SnapshotInvalidationLimitReached", detail);
        if clear_observed_managers {
            builder = builder.observed_field_managers(Vec::new());
        }
        return finish_periodic(ctx, ctx.rv, builder, cluster, sandboxes);
    }

    let mut builder = ctx
        .status(CupelPhase::WaitingProdQuiescent)
        .run_seq(run_seq)
        .snapshot_invalidations(count)
        .snapshot_changed(Some((count, detail.to_string())))
        .ready("False", "SnapshotChanged", detail);
    if clear_observed_managers {
        builder = builder.observed_field_managers(Vec::new());
    }
    commit_and_teardown(
        ctx,
        ctx.rv,
        builder.build(),
        ReconcileOutcome::RequeueImmediate,
        cluster,
        sandboxes,
    )
}

pub(super) struct QuiescentShadowCtx<'a, 's> {
    pub(super) ctx: &'a ReconcileCtx<'a>,
    pub(super) target_st: &'a TargetWorkloadStatus,
    pub(super) assay_id: String,
    pub(super) run_seq: u64,
    pub(super) prod: ClusterSnapshot,
    pub(super) shadow_snap: ClusterSnapshot,
    pub(super) boot_seed: &'s SanitizedSeed,
    pub(super) baseline_seed: &'s SanitizedSeed,
    pub(super) target_info: ControllerTargetInfo,
    pub(super) footprint: DiscoveredFootprint,
}

pub(super) fn handle_quiescent_shadow(
    q: QuiescentShadowCtx<'_, '_>,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let QuiescentShadowCtx {
        ctx,
        target_st,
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
        let refined_seed = Arc::new(sanitize_snapshot(
            &prod,
            &effective_footprint,
            &ctx.cupel.spec,
        ));
        if refined_seed.as_ref() != baseline_seed {
            let observed_list = non_explicit_confirmed_managers(&effective_footprint);
            let active_confirmed: Vec<String> = effective_footprint
                .confirmed_field_managers
                .iter()
                .cloned()
                .collect();
            let pass2_run_seq = run_seq.max(ctx.floor_run_seq).saturating_add(1);
            let pass2_assay_id =
                build_assay_id(ctx.cupel, ctx.ns, ctx.name, ctx.generation, pass2_run_seq);
            let pass2_ns = sandbox_namespace_name(&pass2_assay_id);
            let refined_digest = refined_seed.digest();

            // Persist learned managers, monotonic `assayRunCounter`, and Pass-2
            // `activeAssay` BEFORE tearing down Pass 1 or provisioning Pass 2 so
            // a failed status write leaves Pass 1 intact for retry and a failed
            // teardown/provision never loses learned managers or collides on a
            // terminating `cupeler-assay-*` Namespace.
            let status = ctx
                .status(CupelPhase::RunningShadow)
                .run_seq(pass2_run_seq)
                .snapshot_invalidations(ctx.prev_snapshot_invalidations)
                .active_assay(Some(ActiveAssayStatus {
                    assay_id: pass2_assay_id.clone(),
                    run_seq: pass2_run_seq,
                    sandbox_namespace: pass2_ns.clone(),
                    started_generation: ctx.generation,
                    target_uid: target_st.uid.clone(),
                    target_generation: target_st.generation,
                    snapshot_digest: refined_digest.clone(),
                    confirmed_field_managers: active_confirmed,
                }))
                .observed_field_managers(observed_list)
                .wildcard_rbac(effective_footprint.has_wildcard_rbac)
                .unversioned_crd(effective_footprint.has_unversioned_custom_resources)
                .ready(
                    "False",
                    "RefiningFieldManagers",
                    "confirmed shadow field managers; booting refined shadow oracle",
                )
                .build();
            let updated = cluster.update_cupel_status(ctx.ns, ctx.name, ctx.rv, status)?;

            teardown_all_sandboxes(sandboxes, ctx.ns, ctx.name)?;
            if let Some(early) = provision_sandbox(
                ctx,
                ProvisionSandboxParams {
                    assay_id: &pass2_assay_id,
                    run_seq: pass2_run_seq,
                    sandbox_namespace: &pass2_ns,
                    target_st,
                    snapshot_digest: &refined_digest,
                    seed: Arc::clone(&refined_seed),
                    observable_gvrs: collect_observable_gvrs(&effective_footprint),
                    rv: updated.metadata.resource_version.as_deref(),
                    has_wildcard_rbac: effective_footprint.has_wildcard_rbac,
                    has_unversioned_crd: effective_footprint.has_unversioned_custom_resources,
                },
                cluster,
                sandboxes,
            )? {
                return Ok(early);
            }
            let outcome = match sandboxes.poll_sandbox(&pass2_assay_id)? {
                ShadowPollStatus::Settling { .. } => {
                    ReconcileOutcome::RequeueAfterSecs(shadow_poll_interval_secs(&ctx.cupel.spec))
                }
                _ => ReconcileOutcome::RequeueImmediate,
            };
            return Ok(outcome);
        }
    }

    let observed_managers = non_explicit_confirmed_managers(&effective_footprint);
    finish_quiescent_assay(
        ctx,
        QuiescentAssayData {
            assay_id,
            run_seq,
            target_st,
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

pub(super) struct TerminalPollCtx {
    pub(super) assay_id: String,
    pub(super) run_seq: u64,
    pub(super) status: ShadowPollStatus,
    pub(super) has_wildcard_rbac: bool,
    pub(super) has_unversioned_crd: bool,
}

/// Shared handler for terminal `TimedOut` / `Failed` sandbox poll statuses.
pub(super) fn handle_terminal_poll(
    ctx: &ReconcileCtx<'_>,
    poll: TerminalPollCtx,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    match poll.status {
        ShadowPollStatus::TimedOut { elapsed_secs } => finish_timeout_or_failure(
            ctx,
            TerminalAssayOutcome {
                assay_id: poll.assay_id,
                run_seq: poll.run_seq,
                verdict: AssayVerdict::ShadowTimedOut,
                reason: "ShadowTimedOut",
                message: format!("shadow controller failed to settle within {elapsed_secs}s"),
                drift_class: Some(DriftClass::WriteWarOrHotLoop),
                rv: ctx.rv,
                has_wildcard_rbac: poll.has_wildcard_rbac,
                has_unversioned_crd: poll.has_unversioned_crd,
            },
            cluster,
            sandboxes,
        ),
        ShadowPollStatus::Failed { reason } => finish_timeout_or_failure(
            ctx,
            TerminalAssayOutcome {
                assay_id: poll.assay_id,
                run_seq: poll.run_seq,
                verdict: AssayVerdict::SandboxFailed,
                reason: "SandboxFailed",
                message: reason,
                drift_class: None,
                rv: ctx.rv,
                has_wildcard_rbac: poll.has_wildcard_rbac,
                has_unversioned_crd: poll.has_unversioned_crd,
            },
            cluster,
            sandboxes,
        ),
        ShadowPollStatus::Settling { .. } | ShadowPollStatus::Quiescent(_) => unreachable!(),
    }
}

pub(super) fn poll_active_assay(
    ctx: &ReconcileCtx<'_>,
    active_sandboxes: &[ActiveSandboxInfo],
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
    let Some(live_sb) = active_sandboxes
        .iter()
        .find(|sb| sb.assay_id == active.assay_id)
    else {
        return Ok(None);
    };
    let run_seq = active
        .run_seq
        .max(live_sb.run_seq)
        .max(ctx.floor_run_seq)
        .max(1);
    active.run_seq = run_seq;

    let target_valid = target_st.uid == active.target_uid
        && target_st.generation == active.target_generation
        && target_st.is_rollout_progressed()
        && !target_st.annotations.contains_key(ctx.pause_annotation);
    if !target_valid {
        return invalidate_active_sandbox(
            ctx,
            &active.assay_id,
            run_seq,
            "target workload UID, generation, or rollout state changed during shadow run",
            true,
            cluster,
            sandboxes,
        )
        .map(Some);
    }

    match sandboxes.poll_sandbox(&active.assay_id)? {
        ShadowPollStatus::Settling { .. } => {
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
        status @ (ShadowPollStatus::TimedOut { .. } | ShadowPollStatus::Failed { .. }) => {
            handle_terminal_poll(
                ctx,
                TerminalPollCtx {
                    assay_id: active.assay_id,
                    run_seq,
                    status,
                    has_wildcard_rbac: ctx.prev_has_wildcard_rbac,
                    has_unversioned_crd: ctx.prev_has_unversioned_crd,
                },
                cluster,
                sandboxes,
            )
            .map(Some)
        }
        ShadowPollStatus::Quiescent(shadow_snap) => {
            let (target_info, mut footprint) = match inspect_and_discover(ctx, cluster, sandboxes)?
            {
                Ok(pair) => pair,
                Err(early) => return Ok(Some(early)),
            };
            footprint.add_confirmed_managers(&active.confirmed_field_managers);
            let frames = cluster.observation_frames_with_quiet_period(
                ctx.target_ns,
                &ctx.cupel.spec.target_ref,
                &footprint,
                ctx.prev_last_rem_at,
                ctx.cupel.spec.prod_quiet_period_seconds,
            )?;
            let q_verdict = evaluate_prod_quiescence(ctx, &footprint, &frames, cluster)?;
            match q_verdict {
                QuiescenceVerdict::Quiescent { .. } => {}
                QuiescenceVerdict::SingleControllerHotLoop { .. }
                | QuiescenceVerdict::TwoControllerWriteWar { .. } => {
                    return handle_oscillation(
                        ctx,
                        target_st,
                        q_verdict,
                        footprint.has_wildcard_rbac,
                        footprint.has_unversioned_custom_resources,
                        cluster,
                        sandboxes,
                    )
                    .map(Some);
                }
                QuiescenceVerdict::InsufficientSamples | QuiescenceVerdict::Settling { .. } => {
                    return invalidate_active_sandbox(
                        ctx,
                        &active.assay_id,
                        run_seq,
                        "production cluster was no longer quiescent when shadow assay completed",
                        false,
                        cluster,
                        sandboxes,
                    )
                    .map(Some);
                }
            }
            let prod = cluster.snapshot_cluster(&footprint, ctx.target_ns)?;
            let current_seed = sanitize_snapshot(&prod, &footprint, &ctx.cupel.spec);
            if current_seed.digest() != active.snapshot_digest {
                return invalidate_active_sandbox(
                    ctx,
                    &active.assay_id,
                    run_seq,
                    "sanitized production inputs changed during shadow run",
                    false,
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
                    target_st,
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
