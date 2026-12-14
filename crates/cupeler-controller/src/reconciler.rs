//! Reconciliation state machine for `Cupel` (`cupeler.org/v1alpha1`)
//! resources.
//!
//! Every transition derives exclusively from durable cluster state
//! (`Cupel` metadata/status, active `cupeler-assay-*` sandboxes, and durable
//! `cupeler.org/fenced-by` / `cupeler.org/circuit-broken` annotations on the
//! target workload), so mid-flight controller restarts recover deterministically.

use std::collections::BTreeSet;

use cupeler_core::diff::diff_observables;
use cupeler_core::discovery::discover_footprint;
use cupeler_core::quiescence::{QuiescenceVerdict, evaluate_quiescence};
use cupeler_core::remediate::{
    RemediationStep, plan_divergence_remediation, plan_oscillation_remediation,
};
use cupeler_core::sanitize::sanitize_snapshot;
use cupeler_sandbox::backend::{SandboxBackend, SandboxRequest, ShadowPollStatus};
use cupeler_types::{
    ActiveAssayStatus, AssayMode, AssaySummary, AssayVerdict, CupelCondition, CupelPhase,
    CupelStatus, DriftClass, RemediationActionKind, ResourceDivergence,
};

use crate::port::{ClusterPort, PortError};

/// Finalizer placed on every `Cupel` to guarantee sandbox and fence cleanup.
pub const FINALIZER_NAME: &str = "cupeler.org/finalizer";
/// Durable annotation identifying which `Cupel` (`<ns>/<name>`) holds an
/// active scrub fence on the target workload.
pub const FENCED_BY_ANNOTATION: &str = "cupeler.org/fenced-by";
/// Durable circuit-breaker latch written when a write war scales target to 0.
pub const CIRCUIT_BROKEN_ANNOTATION: &str = "cupeler.org/circuit-broken";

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

/// Optional ephemeral memory used only to simulate broken non-durable state
/// under test mutation ([`BugMutation::EphemeralOnlyFenceMemory`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EphemeralControllerMemory {
    /// Targets fenced solely in controller memory (lost upon restart).
    pub fenced_targets: BTreeSet<String>,
}

/// Fault-injection switches verifying that the ESR model checker catches
/// real controller state-machine regressions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BugMutation {
    /// Normal, verified controller behavior.
    #[default]
    None,
    /// Skip tearing down active scratch sandboxes when a `Cupel` is deleted.
    SkipSandboxCleanupOnDelete,
    /// Track scrub fencing only in ephemeral controller memory rather than
    /// durable target annotations.
    EphemeralOnlyFenceMemory,
}

fn sanitize_assay_id(ns: &str, name: &str, generation: i64) -> String {
    let raw = format!("{ns}-{name}-g{generation}");
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn make_condition(
    kind: &str,
    status: &str,
    reason: &str,
    message: &str,
    observed_generation: Option<i64>,
) -> CupelCondition {
    CupelCondition {
        r#type: kind.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        message: message.to_string(),
        observed_generation,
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

/// Reconciles the [`Cupel`](cupeler_types::Cupel) identified by `(ns, name)` using `cluster` and
/// `sandboxes`.
pub fn reconcile_cupel(
    ns: &str,
    name: &str,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
) -> Result<ReconcileOutcome, PortError> {
    let mut unused = EphemeralControllerMemory::default();
    reconcile_cupel_with_mutation(ns, name, cluster, sandboxes, &mut unused, BugMutation::None)
}

/// Internal entry point accepting [`BugMutation`] for ESR mutation testing.
pub fn reconcile_cupel_with_mutation(
    ns: &str,
    name: &str,
    cluster: &mut impl ClusterPort,
    sandboxes: &mut impl SandboxBackend,
    ephemeral: &mut EphemeralControllerMemory,
    mutation: BugMutation,
) -> Result<ReconcileOutcome, PortError> {
    let Some(cupel) = cluster.get_cupel(ns, name)? else {
        if mutation != BugMutation::SkipSandboxCleanupOnDelete {
            teardown_all_sandboxes(sandboxes, ns, name)?;
        }
        return Ok(ReconcileOutcome::AwaitChange);
    };

    let owner_tag = format!("{ns}/{name}");
    let target_ns = cupel.spec.target_ref.namespace.as_deref().unwrap_or(ns);
    let rv = cupel.metadata.resource_version.as_deref();
    let generation = cupel.metadata.generation.unwrap_or(1);
    let pause_annotation = cupel.spec.remediation.pause_annotation.clone();

    // 1. Finalizer deletion path: guarantee zero leaked sandboxes and fences.
    if cupel.metadata.deletion_timestamp.is_some() {
        if mutation != BugMutation::SkipSandboxCleanupOnDelete {
            teardown_all_sandboxes(sandboxes, ns, name)?;
        }
        if mutation == BugMutation::EphemeralOnlyFenceMemory {
            if ephemeral.fenced_targets.remove(&owner_tag) {
                let _ = cluster.unfence_and_restart_target(
                    target_ns,
                    &cupel.spec.target_ref,
                    &pause_annotation,
                    None,
                    &format!("delete-{generation}"),
                );
            }
        } else if let Ok((anns, _)) =
            cluster.target_annotations_and_replicas(target_ns, &cupel.spec.target_ref)
            && anns.get(FENCED_BY_ANNOTATION).map(String::as_str) == Some(owner_tag.as_str())
        {
            cluster.unfence_and_restart_target(
                target_ns,
                &cupel.spec.target_ref,
                &pause_annotation,
                Some(&owner_tag),
                &format!("delete-{generation}"),
            )?;
        }

        let mut remaining = cupel.metadata.finalizers.clone().unwrap_or_default();
        remaining.retain(|f| f != FINALIZER_NAME);
        cluster.patch_cupel_finalizers(ns, name, rv, remaining)?;
        return Ok(ReconcileOutcome::AwaitChange);
    }

    // 2. Ensure our finalizer is present before touching any external state.
    let mut finalizers = cupel.metadata.finalizers.clone().unwrap_or_default();
    if !finalizers.iter().any(|f| f == FINALIZER_NAME) {
        finalizers.push(FINALIZER_NAME.to_string());
        cluster.patch_cupel_finalizers(ns, name, rv, finalizers)?;
        return Ok(ReconcileOutcome::RequeueImmediate);
    }

    // 3. Tear down sandboxes belonging to older Cupel generations.
    teardown_stale_sandboxes(sandboxes, ns, name, generation)?;

    let (target_anns, _) =
        cluster.target_annotations_and_replicas(target_ns, &cupel.spec.target_ref)?;
    let assay_id = sanitize_assay_id(ns, name, generation);

    // 4. Durable circuit-breaker latch check (survives controller restarts).
    if target_anns
        .get(CIRCUIT_BROKEN_ANNOTATION)
        .map(String::as_str)
        == Some("true")
    {
        teardown_all_sandboxes(sandboxes, ns, name)?;
        let status = CupelStatus {
            observed_generation: Some(generation),
            phase: CupelPhase::CircuitBroken,
            active_assay: None,
            last_assay: Some(AssaySummary {
                assay_id,
                generation,
                verdict: AssayVerdict::Oscillating,
                drift_class: Some(DriftClass::WriteWarOrHotLoop),
                recommended_action: Some(RemediationActionKind::CircuitBreak),
                divergences: Vec::new(),
                message: Some("target circuit-broken due to write war".into()),
            }),
            conditions: vec![make_condition(
                "Ready",
                "False",
                "CircuitBroken",
                "target scaled to 0 after write war",
                Some(generation),
            )],
        };
        cluster.update_cupel_status(ns, name, rv, status)?;
        return Ok(ReconcileOutcome::AwaitChange);
    }

    // 5. Complete interrupted fence -> scrub -> unfence recovery deterministically.
    if target_anns.get(FENCED_BY_ANNOTATION).map(String::as_str) == Some(owner_tag.as_str()) {
        cluster.unfence_and_restart_target(
            target_ns,
            &cupel.spec.target_ref,
            &pause_annotation,
            Some(&owner_tag),
            &format!("{assay_id}-resume"),
        )?;
        let next_status = CupelStatus {
            observed_generation: None,
            phase: CupelPhase::Remediating,
            active_assay: None,
            last_assay: cupel.status.as_ref().and_then(|s| s.last_assay.clone()),
            conditions: vec![make_condition(
                "Ready",
                "False",
                "Remediating",
                "unfenced target workload; awaiting verification assay",
                None,
            )],
        };
        cluster.update_cupel_status(ns, name, rv, next_status)?;
        return Ok(ReconcileOutcome::RequeueImmediate);
    } else if mutation == BugMutation::EphemeralOnlyFenceMemory
        && ephemeral.fenced_targets.remove(&owner_tag)
    {
        cluster.unfence_and_restart_target(
            target_ns,
            &cupel.spec.target_ref,
            &pause_annotation,
            None,
            &format!("{assay_id}-resume"),
        )?;
        let next_status = CupelStatus {
            observed_generation: None,
            phase: CupelPhase::Remediating,
            active_assay: None,
            last_assay: cupel.status.as_ref().and_then(|s| s.last_assay.clone()),
            conditions: vec![make_condition(
                "Ready",
                "False",
                "Remediating",
                "unfenced target workload; awaiting verification assay",
                None,
            )],
        };
        cluster.update_cupel_status(ns, name, rv, next_status)?;
        return Ok(ReconcileOutcome::RequeueImmediate);
    }

    // 6. Terminal state idempotency for the current generation (keeps timer cycles observable-free).
    let active_sandboxes = sandboxes.active_sandboxes(ns, name);
    if let Some(st) = &cupel.status
        && st.observed_generation == Some(generation)
        && st.active_assay.is_none()
        && active_sandboxes.is_empty()
    {
        let settled_for_gen = match st.phase {
            CupelPhase::Converged | CupelPhase::CircuitBroken => true,
            CupelPhase::Diverged | CupelPhase::Oscillating => cupel.spec.mode == AssayMode::Audit,
            CupelPhase::Pending
            | CupelPhase::WaitingProdQuiescent
            | CupelPhase::RunningShadow
            | CupelPhase::Remediating => false,
        };
        if settled_for_gen {
            return Ok(if cupel.spec.schedule_interval_seconds > 0 {
                ReconcileOutcome::RequeueAfterSecs(cupel.spec.schedule_interval_seconds)
            } else {
                ReconcileOutcome::AwaitChange
            });
        }
    }

    // 7. Inspect target & evaluate prod quiescence / oscillation.
    let target_info = cluster.inspect_target(target_ns, &cupel.spec.target_ref)?;
    let sample_snap = cluster.snapshot_cluster(None, target_ns)?;
    let footprint = discover_footprint(&target_info, &cupel.spec.discovery, &sample_snap);
    let frames = cluster.observation_frames(target_ns, &cupel.spec.target_ref, &footprint)?;

    match evaluate_quiescence(&frames, cupel.spec.prod_quiet_period_seconds, 3) {
        QuiescenceVerdict::InsufficientSamples | QuiescenceVerdict::Settling { .. } => {
            let status = CupelStatus {
                observed_generation: None,
                phase: CupelPhase::WaitingProdQuiescent,
                active_assay: None,
                last_assay: cupel.status.as_ref().and_then(|s| s.last_assay.clone()),
                conditions: vec![make_condition(
                    "Ready",
                    "False",
                    "WaitingProdQuiescent",
                    "waiting for production write churn to settle",
                    None,
                )],
            };
            cluster.update_cupel_status(ns, name, rv, status)?;
            Ok(ReconcileOutcome::RequeueAfterSecs(
                cupel.spec.prod_quiet_period_seconds.max(1),
            ))
        }
        QuiescenceVerdict::SingleControllerHotLoop {
            key, rv_changes, ..
        }
        | QuiescenceVerdict::TwoControllerWriteWar {
            key, rv_changes, ..
        } => {
            teardown_all_sandboxes(sandboxes, ns, name)?;
            let plan = plan_oscillation_remediation(&cupel.spec);
            let mut circuit_broken = false;
            for step in &plan.executable_steps {
                if let RemediationStep::CircuitBreakScaleZero { pause_annotation } = step {
                    cluster.circuit_break_target(
                        target_ns,
                        &cupel.spec.target_ref,
                        pause_annotation,
                        cupel.spec.remediation.allow_scale_to_zero_circuit_break,
                    )?;
                    circuit_broken = true;
                }
            }
            let phase = if circuit_broken {
                CupelPhase::CircuitBroken
            } else {
                CupelPhase::Oscillating
            };
            let status = if circuit_broken {
                CupelStatus {
                    observed_generation: Some(generation),
                    phase,
                    active_assay: None,
                    last_assay: Some(AssaySummary {
                        assay_id,
                        generation,
                        verdict: AssayVerdict::Oscillating,
                        drift_class: plan.drift_class,
                        recommended_action: Some(plan.recommended_action),
                        divergences: Vec::new(),
                        message: Some("target circuit-broken due to write war".into()),
                    }),
                    conditions: vec![make_condition(
                        "Ready",
                        "False",
                        "CircuitBroken",
                        "target scaled to 0 after write war",
                        Some(generation),
                    )],
                }
            } else {
                CupelStatus {
                    observed_generation: Some(generation),
                    phase,
                    active_assay: None,
                    last_assay: Some(AssaySummary {
                        assay_id,
                        generation,
                        verdict: AssayVerdict::Oscillating,
                        drift_class: plan.drift_class,
                        recommended_action: Some(plan.recommended_action),
                        divergences: vec![ResourceDivergence {
                            key,
                            kind: cupeler_types::DivergenceKind::StatusMismatch,
                            detail: format!(
                                "observed {rv_changes} writes without generation advance"
                            ),
                        }],
                        message: Some("write war or hot-loop detected in prod".into()),
                    }),
                    conditions: vec![make_condition(
                        "Ready",
                        "False",
                        "Oscillating",
                        "production write churn without generation advance",
                        Some(generation),
                    )],
                }
            };
            cluster.update_cupel_status(ns, name, rv, status)?;
            Ok(
                if circuit_broken || cupel.spec.schedule_interval_seconds == 0 {
                    ReconcileOutcome::AwaitChange
                } else {
                    ReconcileOutcome::RequeueAfterSecs(cupel.spec.schedule_interval_seconds)
                },
            )
        }
        QuiescenceVerdict::Quiescent { .. } => {
            // 8. Snapshot & sanitize inputs, then ensure & poll scratch sandbox.
            let prod = cluster.snapshot_cluster(Some(&footprint), target_ns)?;
            let seed = sanitize_snapshot(&prod, &footprint, &cupel.spec, target_ns);
            let sandbox_namespace = format!("cupeler-assay-{assay_id}");

            sandboxes.ensure_sandbox(SandboxRequest {
                assay_id: assay_id.clone(),
                sandbox_namespace: sandbox_namespace.clone(),
                cupel_ns: ns.to_string(),
                cupel_name: name.to_string(),
                started_generation: generation,
                seed: seed.clone(),
                oracle_quiet_period_secs: cupel.spec.oracle_quiet_period_seconds,
                max_settle_timeout_secs: cupel.spec.max_settle_timeout_seconds,
            })?;

            match sandboxes.poll_sandbox(&assay_id)? {
                ShadowPollStatus::Settling { .. } => {
                    let status = CupelStatus {
                        observed_generation: None,
                        phase: CupelPhase::RunningShadow,
                        active_assay: Some(ActiveAssayStatus {
                            assay_id,
                            sandbox_namespace,
                            started_generation: generation,
                            remediating: false,
                        }),
                        last_assay: cupel.status.as_ref().and_then(|s| s.last_assay.clone()),
                        conditions: vec![make_condition(
                            "Ready",
                            "False",
                            "RunningShadow",
                            "scratch shadow controller is settling",
                            None,
                        )],
                    };
                    cluster.update_cupel_status(ns, name, rv, status)?;
                    Ok(ReconcileOutcome::RequeueAfterSecs(1))
                }
                ShadowPollStatus::TimedOut { elapsed_secs } => {
                    sandboxes.teardown_sandbox(&assay_id)?;
                    let status = CupelStatus {
                        observed_generation: Some(generation),
                        phase: CupelPhase::Diverged,
                        active_assay: None,
                        last_assay: Some(AssaySummary {
                            assay_id,
                            generation,
                            verdict: AssayVerdict::ShadowTimedOut,
                            drift_class: Some(DriftClass::WriteWarOrHotLoop),
                            recommended_action: Some(RemediationActionKind::None),
                            divergences: Vec::new(),
                            message: Some(format!(
                                "shadow controller failed to settle within {elapsed_secs}s"
                            )),
                        }),
                        conditions: vec![make_condition(
                            "Ready",
                            "False",
                            "ShadowTimedOut",
                            "shadow controller exceeded maxSettleTimeoutSeconds",
                            Some(generation),
                        )],
                    };
                    cluster.update_cupel_status(ns, name, rv, status)?;
                    Ok(if cupel.spec.schedule_interval_seconds > 0 {
                        ReconcileOutcome::RequeueAfterSecs(cupel.spec.schedule_interval_seconds)
                    } else {
                        ReconcileOutcome::AwaitChange
                    })
                }
                ShadowPollStatus::Quiescent(shadow_snap) => {
                    let divergences =
                        diff_observables(&prod, &shadow_snap, &seed, &footprint, &cupel.spec);
                    sandboxes.teardown_sandbox(&assay_id)?;

                    if divergences.is_empty() {
                        let status = CupelStatus {
                            observed_generation: Some(generation),
                            phase: CupelPhase::Converged,
                            active_assay: None,
                            last_assay: Some(AssaySummary {
                                assay_id,
                                generation,
                                verdict: AssayVerdict::Pass,
                                drift_class: None,
                                recommended_action: Some(RemediationActionKind::None),
                                divergences: Vec::new(),
                                message: Some("prod matches clean-start shadow observable".into()),
                            }),
                            conditions: vec![make_condition(
                                "Ready",
                                "True",
                                "Converged",
                                "prod matches clean-start shadow observable",
                                Some(generation),
                            )],
                        };
                        cluster.update_cupel_status(ns, name, rv, status)?;
                        return Ok(if cupel.spec.schedule_interval_seconds > 0 {
                            ReconcileOutcome::RequeueAfterSecs(cupel.spec.schedule_interval_seconds)
                        } else {
                            ReconcileOutcome::AwaitChange
                        });
                    }

                    let plan =
                        plan_divergence_remediation(&divergences, &prod, &footprint, &cupel.spec);
                    if plan.executable_steps.is_empty() {
                        let status = CupelStatus {
                            observed_generation: Some(generation),
                            phase: CupelPhase::Diverged,
                            active_assay: None,
                            last_assay: Some(AssaySummary {
                                assay_id,
                                generation,
                                verdict: AssayVerdict::Diverged,
                                drift_class: plan.drift_class,
                                recommended_action: Some(plan.recommended_action),
                                divergences,
                                message: Some("clean-start oracle diverged from prod".into()),
                            }),
                            conditions: vec![make_condition(
                                "Ready",
                                "False",
                                "Diverged",
                                "clean-start oracle diverged from prod",
                                Some(generation),
                            )],
                        };
                        cluster.update_cupel_status(ns, name, rv, status)?;
                        return Ok(if cupel.spec.schedule_interval_seconds > 0 {
                            ReconcileOutcome::RequeueAfterSecs(cupel.spec.schedule_interval_seconds)
                        } else {
                            ReconcileOutcome::AwaitChange
                        });
                    }

                    // 9. Execute remediation steps in strict order.
                    // Note: Fence -> Scrub leaves target durably fenced across a
                    // RequeueImmediate boundary (unless BounceTargetPods) so
                    // crash/restart recovery is explicitly exercised and verified.
                    let mut fenced_during_scrub = false;
                    for step in &plan.executable_steps {
                        match step {
                            RemediationStep::FenceTarget { pause_annotation } => {
                                if mutation == BugMutation::EphemeralOnlyFenceMemory {
                                    ephemeral.fenced_targets.insert(owner_tag.clone());
                                    cluster.apply_target_fence(
                                        target_ns,
                                        &cupel.spec.target_ref,
                                        pause_annotation,
                                        None,
                                    )?;
                                } else {
                                    cluster.apply_target_fence(
                                        target_ns,
                                        &cupel.spec.target_ref,
                                        pause_annotation,
                                        Some(&owner_tag),
                                    )?;
                                }
                                fenced_during_scrub = true;
                            }
                            RemediationStep::ScrubOrphanedObject(key) => {
                                cluster.delete_object(key)?;
                            }
                            RemediationStep::ScrubStaleStatus { key, rule } => {
                                cluster.strip_object_status(key, rule)?;
                            }
                            RemediationStep::UnfenceAndRestartTarget => {
                                // Deliberately defer unfence to the subsequent
                                // reconcile cycle when fenced_during_scrub is true,
                                // ensuring fence durability across restarts is real.
                                if !fenced_during_scrub {
                                    cluster.unfence_and_restart_target(
                                        target_ns,
                                        &cupel.spec.target_ref,
                                        &pause_annotation,
                                        Some(&owner_tag),
                                        &assay_id,
                                    )?;
                                }
                            }
                            RemediationStep::BounceTargetPods => {
                                cluster.bounce_target_pods(
                                    target_ns,
                                    &cupel.spec.target_ref,
                                    &assay_id,
                                )?;
                            }
                            RemediationStep::CircuitBreakScaleZero { pause_annotation } => {
                                cluster.circuit_break_target(
                                    target_ns,
                                    &cupel.spec.target_ref,
                                    pause_annotation,
                                    cupel.spec.remediation.allow_scale_to_zero_circuit_break,
                                )?;
                            }
                        }
                    }

                    let status = CupelStatus {
                        observed_generation: None,
                        phase: CupelPhase::Remediating,
                        active_assay: None,
                        last_assay: Some(AssaySummary {
                            assay_id,
                            generation,
                            verdict: AssayVerdict::Diverged,
                            drift_class: plan.drift_class,
                            recommended_action: Some(plan.recommended_action),
                            divergences,
                            message: Some(
                                "remediated divergence; running verification assay".into(),
                            ),
                        }),
                        conditions: vec![make_condition(
                            "Ready",
                            "False",
                            "Remediating",
                            "applied remediation; awaiting unfence and verification assay",
                            None,
                        )],
                    };
                    cluster.update_cupel_status(ns, name, rv, status)?;
                    Ok(ReconcileOutcome::RequeueImmediate)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::port::{InMemoryCluster, TargetWorkloadState};
    use cupeler_core::discovery::{ControllerTargetInfo, RbacRule};
    use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
    use cupeler_sandbox::backend::InMemorySandboxBackend;
    use cupeler_types::{Cupel, CupelSpec, GvrSelector, ObjectKey, StatusStripRule, TargetRef};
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
                        },
                        RbacRule {
                            api_groups: vec!["gateway.networking.k8s.io".into()],
                            resources: vec!["tcproutes/status".into()],
                            verbs: vec!["patch".into()],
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
                        },
                    ],
                },
                replicas: 1,
                annotations: BTreeMap::new(),
                template_annotations: BTreeMap::new(),
                write_war_active: false,
                contested_key: None,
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
            ReconcileOutcome::RequeueAfterSecs(1)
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
        assert_eq!(cpl.status.expect("st").phase, CupelPhase::Converged);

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
    fn bounce_remediation_runs_on_missed_creation() {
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
        assert_eq!(out, ReconcileOutcome::RequeueImmediate);
        let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert!(
            w.template_annotations
                .contains_key("cupeler.org/restarted-generation")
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

        // Durable circuit-breaker latch holds even if Cupel status is cleared.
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
                "metadata": {"name": "r", "namespace": "apps", "generation": 1},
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
                    "managedFields": [{"manager": "minkgw-controller"}]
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
                "metadata": {"name": "r", "namespace": "apps", "generation": 1}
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

        // Switch to Remediate -> fences target, deletes orphan, strips stale status.
        cluster.upsert_cupel(sample_cupel(AssayMode::Remediate));
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("rem1"),
            ReconcileOutcome::RequeueImmediate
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
            0
        );

        // Next reconcile unfences and requests verification assay; third converges!
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("unfence"),
            ReconcileOutcome::RequeueImmediate
        );
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            1
        );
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
                "cupeler.org/paused",
                Some("minkgw-system/cpl"),
            )
            .expect("fence");
        // Mismatched unfence owner is a safe no-op.
        cluster
            .unfence_and_restart_target(
                "minkgw-system",
                &sample_cupel(AssayMode::Remediate).spec.target_ref,
                "cupeler.org/paused",
                Some("other/cpl"),
                "tok",
            )
            .expect("noop");
        assert_eq!(
            cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
            0
        );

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
                sandbox_namespace: "cupeler-assay-orphan-sb".into(),
                cupel_ns: "minkgw-system".into(),
                cupel_name: "cpl".into(),
                started_generation: 1,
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

    #[test]
    fn mutation_branches_are_exercised_directly() {
        let mut cluster = setup_cluster(AssayMode::Remediate);
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leaked");
        cluster.objects.insert(StoredObject::new(
            svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "leaked", "namespace": "infra", "managedFields": [{"manager": "minkgw-controller"}]},
                "spec": {"type": "ClusterIP"}
            }),
        ));
        let mut sandboxes = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };
        let mut eph = EphemeralControllerMemory::default();
        reconcile_cupel_with_mutation(
            "minkgw-system",
            "cpl",
            &mut cluster,
            &mut sandboxes,
            &mut eph,
            BugMutation::EphemeralOnlyFenceMemory,
        )
        .expect("fin");
        reconcile_cupel_with_mutation(
            "minkgw-system",
            "cpl",
            &mut cluster,
            &mut sandboxes,
            &mut eph,
            BugMutation::EphemeralOnlyFenceMemory,
        )
        .expect("fence");
        assert!(!eph.fenced_targets.is_empty());
        reconcile_cupel_with_mutation(
            "minkgw-system",
            "cpl",
            &mut cluster,
            &mut sandboxes,
            &mut eph,
            BugMutation::EphemeralOnlyFenceMemory,
        )
        .expect("unfence");
        assert!(eph.fenced_targets.is_empty());
    }
}
