//! Drift classification and ordered guarded remediation planning.

use cupeler_types::{
    AssayMode, CupelSpec, DivergenceKind, DriftClass, ObjectKey, RemediationActionKind,
    ResourceDivergence, StatusStripRule,
};

use crate::discovery::DiscoveredFootprint;
use crate::snapshot::ClusterSnapshot;

/// Atomic remediation action emitted in strict execution order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemediationStep {
    /// Pause/fence the target controller before scrubbing dirty state.
    FenceTarget {
        /// Annotation placed on the target `Deployment`.
        pause_annotation: String,
    },
    /// Delete an orphaned child object that clean shadow did not produce.
    ScrubOrphanedObject(ObjectKey),
    /// Remove controller-owned `.status` on a diverged object before restart.
    ScrubStaleStatus {
        /// Object whose `.status` must be scrubbed.
        key: ObjectKey,
        /// Strip rule (`WholeStatus` or `SharedSliceByField`) to apply.
        rule: StatusStripRule,
    },
    /// Unfence and roll the target controller so it starts from scrubbed inputs.
    UnfenceAndRestartTarget,
    /// Bounce target controller pods when prod merely missed an event/create.
    BounceTargetPods,
    /// Scale target controller to zero and apply pause annotation on write wars.
    CircuitBreakScaleZero {
        /// Annotation placed on the target `Deployment`.
        pause_annotation: String,
    },
}

/// Complete remediation assessment and ordered execution plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemediationPlan {
    /// Classified drift kind (`None` when converged).
    pub drift_class: Option<DriftClass>,
    /// Recommended strategy (`None` when converged).
    pub recommended_action: RemediationActionKind,
    /// Steps to execute (`empty` in `AssayMode::Audit`).
    pub executable_steps: Vec<RemediationStep>,
}

fn find_strip_rule(key: &ObjectKey, spec: &CupelSpec) -> StatusStripRule {
    for rule in &spec.status_strip {
        if rule.gvr == key.gvr {
            return rule.clone();
        }
    }
    StatusStripRule::whole_status(key.gvr.clone())
}

/// Plans remediation for an oscillation or write war.
#[must_use]
pub fn plan_oscillation_remediation(spec: &CupelSpec) -> RemediationPlan {
    let executable_steps = if spec.mode == AssayMode::Remediate
        && spec.remediation.allow_scale_to_zero_circuit_break
    {
        vec![RemediationStep::CircuitBreakScaleZero {
            pause_annotation: spec.remediation.pause_annotation.clone(),
        }]
    } else {
        Vec::new()
    };

    RemediationPlan {
        drift_class: Some(DriftClass::WriteWarOrHotLoop),
        recommended_action: RemediationActionKind::CircuitBreak,
        executable_steps,
    }
}

/// Classifies observable divergences and builds an ordered remediation plan.
///
/// Any leftover `.status` mismatch or orphaned child (`MissingInShadow` /
/// `StatusMismatch` / `SpecMismatch`) produces **FenceTarget -> Scrub ->
/// UnfenceAndRestartTarget**, ensuring a restarted controller never inherits
/// dirty cluster state. Pure `UnexpectedInShadow` drift produces
/// `BounceTargetPods`.
#[must_use]
pub fn plan_divergence_remediation(
    divergences: &[ResourceDivergence],
    _prod: &ClusterSnapshot,
    _footprint: &DiscoveredFootprint,
    spec: &CupelSpec,
) -> RemediationPlan {
    if divergences.is_empty() {
        return RemediationPlan {
            drift_class: None,
            recommended_action: RemediationActionKind::None,
            executable_steps: Vec::new(),
        };
    }

    let needs_scrub = divergences.iter().any(|d| {
        matches!(
            d.kind,
            DivergenceKind::MissingInShadow
                | DivergenceKind::StatusMismatch
                | DivergenceKind::SpecMismatch
        )
    });

    if !needs_scrub {
        let executable_steps = if spec.mode == AssayMode::Remediate {
            vec![RemediationStep::BounceTargetPods]
        } else {
            Vec::new()
        };
        return RemediationPlan {
            drift_class: Some(DriftClass::InMemoryOrMissedEventDrift),
            recommended_action: RemediationActionKind::BounceController,
            executable_steps,
        };
    }

    let mut steps = Vec::new();
    if spec.mode == AssayMode::Remediate {
        steps.push(RemediationStep::FenceTarget {
            pause_annotation: spec.remediation.pause_annotation.clone(),
        });
        for div in divergences {
            match div.kind {
                DivergenceKind::MissingInShadow => {
                    steps.push(RemediationStep::ScrubOrphanedObject(div.key.clone()));
                }
                DivergenceKind::StatusMismatch => {
                    steps.push(RemediationStep::ScrubStaleStatus {
                        key: div.key.clone(),
                        rule: find_strip_rule(&div.key, spec),
                    });
                }
                DivergenceKind::SpecMismatch | DivergenceKind::UnexpectedInShadow => {}
            }
        }
        steps.push(RemediationStep::UnfenceAndRestartTarget);
    }

    RemediationPlan {
        drift_class: Some(DriftClass::StaleStateOrOrphanedChildren),
        recommended_action: RemediationActionKind::FenceScrubRestart,
        executable_steps: steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{GvrSelector, TargetRef};

    fn spec_with_mode(mode: AssayMode) -> CupelSpec {
        CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "op".into(),
                namespace: None,
            },
            mode,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: Default::default(),
            status_strip: vec![],
            replay_external_status: Default::default(),
            pod_overrides: Default::default(),
            sandbox: Default::default(),
            remediation: Default::default(),
        }
    }

    #[test]
    fn audit_mode_recommends_without_executable_steps() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "orphan");
        let divs = vec![ResourceDivergence {
            key: svc_key,
            kind: DivergenceKind::MissingInShadow,
            detail: "orphaned".into(),
        }];
        let plan = plan_divergence_remediation(
            &divs,
            &ClusterSnapshot::default(),
            &DiscoveredFootprint::default(),
            &spec_with_mode(AssayMode::Audit),
        );
        assert_eq!(
            plan.drift_class,
            Some(DriftClass::StaleStateOrOrphanedChildren)
        );
        assert_eq!(
            plan.recommended_action,
            RemediationActionKind::FenceScrubRestart
        );
        assert!(plan.executable_steps.is_empty());
    }

    #[test]
    fn remediate_mode_enforces_fence_before_scrub_before_restart() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "orphan");
        let route_key = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
            "apps",
            "r",
        );
        let divs = vec![
            ResourceDivergence {
                key: svc_key.clone(),
                kind: DivergenceKind::MissingInShadow,
                detail: "orphaned".into(),
            },
            ResourceDivergence {
                key: route_key.clone(),
                kind: DivergenceKind::StatusMismatch,
                detail: "leftover status".into(),
            },
        ];
        let plan = plan_divergence_remediation(
            &divs,
            &ClusterSnapshot::default(),
            &DiscoveredFootprint::default(),
            &spec_with_mode(AssayMode::Remediate),
        );
        assert!(matches!(
            plan.executable_steps.first(),
            Some(RemediationStep::FenceTarget { .. })
        ));
        assert!(matches!(
            plan.executable_steps.last(),
            Some(RemediationStep::UnfenceAndRestartTarget)
        ));
        assert!(
            plan.executable_steps
                .contains(&RemediationStep::ScrubOrphanedObject(svc_key))
        );
        assert!(plan.executable_steps.iter().any(|s| matches!(
            s,
            RemediationStep::ScrubStaleStatus { key, .. } if *key == route_key
        )));
    }

    #[test]
    fn missed_creation_plans_bounce_and_write_war_plans_circuit_break() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "missing");
        let bounce = plan_divergence_remediation(
            &[ResourceDivergence {
                key: svc_key,
                kind: DivergenceKind::UnexpectedInShadow,
                detail: "missed".into(),
            }],
            &ClusterSnapshot::default(),
            &DiscoveredFootprint::default(),
            &spec_with_mode(AssayMode::Remediate),
        );
        assert_eq!(
            bounce.recommended_action,
            RemediationActionKind::BounceController
        );
        assert_eq!(
            bounce.executable_steps,
            vec![RemediationStep::BounceTargetPods]
        );

        let cb = plan_oscillation_remediation(&spec_with_mode(AssayMode::Remediate));
        assert_eq!(cb.recommended_action, RemediationActionKind::CircuitBreak);
        assert_eq!(
            cb.executable_steps,
            vec![RemediationStep::CircuitBreakScaleZero {
                pause_annotation: "cupeler.org/paused".into()
            }]
        );
    }
}
